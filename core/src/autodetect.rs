//! Автоподбор стратегий: отдельно для каждой группы сервисов.
//!
//! 1. DNS: адреса целей берутся через DNS-over-HTTPS; системный DNS
//!    сравнивается с ним, чтобы заметить подмену провайдером.
//! 2. Диагностика без обхода: по каждой цели видно, как именно она
//!    блокируется (RST, молчание на ClientHello, зависание после 16 КБ,
//!    блокировка по IP). Цели, заблокированные по IP, из оценки исключаются:
//!    обход DPI им не поможет, нужен VPN.
//! 3. Поиск: группы ищутся одновременно. На каждом шаге запускается один
//!    winws2, где у каждой ищущей группы свой TLS-профиль со своим кандидатом;
//!    проверяются цели этих групп. Кандидаты берутся из генератора по этапам
//!    (разведка → расширение по рабочим fooling → каталог).
//! 4. Кандидат, открывший всё, проверяется ещё два раза. Если поиск исчерпан
//!    без полного успеха — до трёх лучших частичных проверяются повторно и
//!    выбирается самый стабильный.
//! 5. Есть ограничение по времени; по его истечении выбирается лучшее найденное.

use crate::args::{build_args, BuildOptions, EnginePaths};
use crate::catalog::{Catalog, Strategy};
use crate::generator;
use crate::lists::Group;
use crate::probe::{dns_check, probe_ip, resolve, youtube_node_target, DnsCheck, FailKind, ProbeResult, Target, Timeouts};
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Управление процессом winws2. Реализация в приложении — настоящий процесс,
/// в тестах — заглушка.
pub trait Engine {
    /// Запустить движок с аргументами и дождаться готовности.
    /// Ошибка, если процесс сразу завершился (например, неверные аргументы).
    fn start(&mut self, args: Vec<String>) -> impl std::future::Future<Output = Result<(), String>> + Send;
    fn stop(&mut self) -> impl std::future::Future<Output = ()> + Send;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateOutcome {
    pub strategy: Strategy,
    /// Баллы последнего прогона.
    pub score: u32,
    /// Худший результат среди всех прогонов: мера стабильности.
    pub min_score: u32,
    pub max_score: u32,
    pub avg_ms: u64,
    pub runs: u32,
    pub stage: String,
    pub results: Vec<ProbeResult>,
    pub error: Option<String>,
}

impl CandidateOutcome {
    /// Доля успеха в тысячных: оценки с разным max_score сравнимы
    /// (у YouTube после обнаружения видеосервера целей становится больше).
    fn pct(&self, worst: bool) -> u32 {
        let s = if worst { self.min_score } else { self.score };
        if self.max_score == 0 { 0 } else { s * 1000 / self.max_score }
    }
    fn full(&self) -> bool {
        self.error.is_none() && self.max_score > 0 && self.min_score == self.max_score
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GroupStatus {
    /// Ещё ищется.
    #[default]
    Searching,
    /// Без обхода всё открывается.
    NotNeeded,
    /// Найдена стратегия, открывающая всё (проверено трижды).
    Found,
    /// Лучшее найденное открывает не всё.
    Partial,
    /// Ни одна стратегия не помогла.
    Failed,
    /// Все цели группы недоступны по IP — нужен VPN.
    Unreachable,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GroupReport {
    pub group: Option<Group>,
    pub status: GroupStatus,
    pub best: Option<Strategy>,
    pub best_score: u32,
    pub max_score: u32,
    /// Цели, недоступные по IP (из оценки исключены).
    pub unreachable: Vec<String>,
    /// Что показала диагностика без обхода, по-человечески.
    pub diagnosis: Vec<String>,
    pub tried: Vec<CandidateOutcome>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Report {
    pub dns: Vec<DnsCheck>,
    pub dns_spoofed: bool,
    pub baseline: Vec<ProbeResult>,
    pub groups: Vec<GroupReport>,
    pub no_network: bool,
    pub cancelled: bool,
    pub timed_out: bool,
    pub seconds: u64,
    pub runs: u32,
}

impl Report {
    pub fn group(&self, g: Group) -> Option<&GroupReport> {
        self.groups.iter().find(|r| r.group == Some(g))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveGroup {
    pub group: Group,
    pub status: GroupStatus,
    pub stage: String,
    /// Кандидат, проверенный на этом шаге.
    pub current: Option<CandidateOutcome>,
    pub best_name: Option<String>,
    pub best_score: u32,
    pub max_score: u32,
    pub tried: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Progress {
    Dns { checks: Vec<DnsCheck>, spoofed: bool },
    Baseline { results: Vec<ProbeResult>, groups: Vec<GroupReport> },
    Step { run: u32, elapsed: u64, budget: u64, groups: Vec<LiveGroup> },
    Done { report: Report },
}

pub struct Detector<'a> {
    pub catalog: &'a Catalog,
    pub targets: Vec<Target>,
    pub paths: EnginePaths,
    pub opts: BuildOptions,
    pub timeouts: Timeouts,
    pub cancel: Arc<AtomicBool>,
    /// Предел времени на весь подбор.
    pub budget: Duration,
    /// Какие группы подбирать.
    pub groups: Vec<Group>,
    /// Стратегии остальных групп, которые остаются включёнными во время подбора
    /// (используется при самовосстановлении одной группы).
    pub fixed: Vec<(Group, Strategy)>,
    /// Что работало до этого подбора: пробуется первым.
    pub prior: Vec<(Group, Strategy)>,
    /// Ключи стратегий, которые пользователь забраковал: проверку они проходят,
    /// но сама программа или сайт с ними не открывается.
    pub rejected: Vec<(Group, String)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Seeds,
    Proven,
    Expand,
    Extras,
    Final,
    Done,
}

impl Phase {
    fn title(self) -> &'static str {
        match self {
            Phase::Seeds => "разведка",
            Phase::Proven => "проверенные стратегии",
            Phase::Expand => "подбор по рабочим приёмам",
            Phase::Extras => "запасные стратегии",
            Phase::Final => "проверка стабильности",
            Phase::Done => "готово",
        }
    }
}

enum Pick {
    New(Strategy),
    Verify(usize),
}

struct Search {
    group: Group,
    targets: Vec<Target>,
    phase: Phase,
    queue: VecDeque<Strategy>,
    keys: HashSet<String>,
    verify: Option<(usize, u32)>,
    final_list: VecDeque<usize>,
    report: GroupReport,
}

impl Search {
    fn max(&self) -> u32 {
        self.targets.iter().map(|t| t.weight).sum()
    }

    fn next(&mut self, catalog: &Catalog) -> Option<Pick> {
        if self.phase == Phase::Done {
            return None;
        }
        if let Some((i, _)) = self.verify {
            return Some(Pick::Verify(i));
        }
        loop {
            if self.phase != Phase::Final {
                while let Some(s) = self.queue.pop_front() {
                    if self.keys.insert(s.key()) {
                        return Some(Pick::New(s));
                    }
                }
            }
            match self.phase {
                Phase::Seeds => {
                    self.queue = generator::proven(catalog, self.group).into();
                    self.phase = Phase::Proven;
                }
                Phase::Proven => {
                    let scores: Vec<(String, u32)> = self.report.tried.iter().map(|o| (o.strategy.id.clone(), o.pct(false))).collect();
                    self.queue = generator::expand(&generator::rank_foolings(&scores)).into();
                    self.phase = Phase::Expand;
                }
                Phase::Expand => {
                    let keys: Vec<String> = self.keys.iter().cloned().collect();
                    self.queue = generator::extras(catalog, &keys).into();
                    self.phase = Phase::Extras;
                }
                Phase::Extras => {
                    let mut idx: Vec<usize> = (0..self.report.tried.len()).filter(|i| self.report.tried[*i].score > 0).collect();
                    idx.sort_by(|a, b| {
                        let (a, b) = (&self.report.tried[*a], &self.report.tried[*b]);
                        b.pct(false).cmp(&a.pct(false)).then(a.avg_ms.cmp(&b.avg_ms))
                    });
                    self.final_list = idx.into_iter().take(3).collect();
                    self.phase = Phase::Final;
                }
                Phase::Final => {
                    if let Some(i) = self.final_list.pop_front() {
                        self.verify = Some((i, 2));
                        return Some(Pick::Verify(i));
                    }
                    self.finish();
                    return None;
                }
                Phase::Done => return None,
            }
        }
    }

    fn on_new(&mut self, o: CandidateOutcome) {
        let full = o.full();
        self.report.tried.push(o);
        if full {
            self.verify = Some((self.report.tried.len() - 1, 2));
        }
    }

    fn on_verify(&mut self, i: usize, o: CandidateOutcome) {
        let t = &mut self.report.tried[i];
        t.avg_ms = (t.avg_ms * t.runs as u64 + o.avg_ms) / (t.runs as u64 + 1);
        t.runs += 1;
        // max_score мог вырасти (добавился видеосервер YouTube): старый минимум
        // пересчитывается в новую шкалу, затем берётся худший из двух.
        let scaled = if t.max_score == 0 { 0 } else { t.min_score * o.max_score / t.max_score };
        t.min_score = scaled.min(o.score);
        t.max_score = o.max_score;
        if o.score < t.score || o.error.is_some() {
            t.results = o.results;
            t.error = o.error;
        }
        t.score = o.score;
        let full = t.full();
        let Some((_, rem)) = self.verify.as_mut() else { return };
        *rem -= 1;
        if !full && self.phase != Phase::Final {
            self.verify = None; // не подтвердилась — ищем дальше
        } else if *rem == 0 {
            self.verify = None;
            if full {
                self.finish();
            }
        }
    }

    /// Выбрать лучший результат и закончить поиск.
    fn finish(&mut self) {
        self.phase = Phase::Done;
        self.verify = None;
        let best = self
            .report
            .tried
            .iter()
            .filter(|o| o.error.is_none() && o.score > 0)
            .max_by(|a, b| {
                a.pct(true).cmp(&b.pct(true)).then(a.runs.cmp(&b.runs)).then(a.pct(false).cmp(&b.pct(false))).then(b.avg_ms.cmp(&a.avg_ms))
            })
            .cloned();
        match best {
            Some(b) => {
                self.report.status = if b.full() { GroupStatus::Found } else { GroupStatus::Partial };
                self.report.best_score = b.min_score.min(b.score);
                self.report.max_score = b.max_score;
                self.report.best = Some(b.strategy);
            }
            None => self.report.status = GroupStatus::Failed,
        }
    }

    fn live(&self, current: Option<CandidateOutcome>) -> LiveGroup {
        let best = self.report.tried.iter().filter(|o| o.error.is_none()).max_by(|a, b| a.pct(true).cmp(&b.pct(true)).then(b.avg_ms.cmp(&a.avg_ms)));
        LiveGroup {
            group: self.group,
            status: self.report.status,
            stage: self.phase.title().into(),
            current,
            best_name: best.map(|b| b.strategy.name.clone()),
            best_score: best.map(|b| b.min_score).unwrap_or(0),
            max_score: best.map(|b| b.max_score).unwrap_or(self.max()),
            tried: self.report.tried.len(),
        }
    }
}

fn kind_text(k: FailKind) -> &'static str {
    match k {
        FailKind::None => "открывается",
        FailKind::Dns => "адрес не найден",
        FailKind::Tcp => "нет TCP-соединения — блокировка по IP, поможет только VPN",
        FailKind::Reset => "соединение сбрасывается (RST) — блокировка по имени сайта",
        FailKind::TlsTimeout => "ClientHello без ответа — блокировка по имени сайта",
        FailKind::Stall => "загрузка замирает после первых килобайт — замедление ТСПУ",
        FailKind::Tls => "ошибка TLS — провайдер подменяет ответ",
        FailKind::Other => "другая ошибка",
    }
}

impl<'a> Detector<'a> {
    pub async fn run<E: Engine, F: FnMut(Progress)>(&self, engine: &mut E, mut on: F) -> Report {
        let started = Instant::now();
        let mut rep = Report::default();
        let mut targets: Vec<Target> = self.targets.iter().filter(|t| self.groups.contains(&t.group)).cloned().collect();

        // 1. DNS
        let mut ips = resolve_all(&targets).await;
        let dns_hosts: Vec<&str> = ["www.youtube.com", "discord.com", "telegram.org", "rutracker.org"]
            .into_iter()
            .filter(|h| targets.iter().any(|t| t.host == *h))
            .collect();
        rep.dns = join_all(dns_hosts.iter().map(|h| dns_check(h))).await;
        rep.dns_spoofed = rep.dns.iter().any(|d| d.suspicious);
        on(Progress::Dns { checks: rep.dns.clone(), spoofed: rep.dns_spoofed });
        if ips.values().all(|v| v.is_empty()) {
            rep.no_network = true;
            return self.done(rep, started, &mut on);
        }

        // 2. Диагностика без обхода (или с уже работающими стратегиями других групп)
        engine.stop().await;
        if !self.fixed.is_empty() {
            let _ = engine.start(self.args(&[])).await;
        }
        rep.baseline = measure(&targets, &ips, self.timeouts).await;
        if let Some((node, list)) = live_node(&rep.baseline).await {
            ips.insert(node.host.clone(), list);
            rep.baseline.extend(measure(std::slice::from_ref(&node), &ips, self.timeouts).await);
            targets.push(node);
        }
        let mut searches: Vec<Search> = Vec::new();
        for g in &self.groups {
            let mine: Vec<(&Target, &ProbeResult)> = targets.iter().zip(&rep.baseline).filter(|(t, _)| t.group == *g).collect();
            let mut gr = GroupReport { group: Some(*g), ..Default::default() };
            for (t, r) in &mine {
                gr.diagnosis.push(format!("{}: {}", t.host, kind_text(r.kind)));
                if matches!(r.kind, FailKind::Tcp | FailKind::Dns) {
                    gr.unreachable.push(t.id.clone());
                }
            }
            let reachable: Vec<Target> = mine.iter().filter(|(t, _)| !gr.unreachable.contains(&t.id)).map(|(t, _)| (*t).clone()).collect();
            gr.max_score = reachable.iter().map(|t| t.weight).sum();
            gr.status = if mine.is_empty() || reachable.is_empty() {
                GroupStatus::Unreachable
            } else if mine.iter().filter(|(t, _)| !gr.unreachable.contains(&t.id)).all(|(_, r)| r.ok) {
                GroupStatus::NotNeeded
            } else {
                GroupStatus::Searching
            };
            let phase = if gr.status == GroupStatus::Searching { Phase::Seeds } else { Phase::Done };
            let prior = self.prior.iter().filter(|(p, _)| p == g).map(|(_, s)| s.clone());
            // Для Discord сначала то, что проверено на самой программе многими людьми.
            let first = if *g == Group::Discord { generator::proven(self.catalog, *g) } else { vec![] };
            searches.push(Search {
                group: *g,
                targets: reachable,
                phase,
                queue: prior.chain(first).chain(generator::seeds()).collect(),
                keys: self.rejected.iter().filter(|(r, _)| r == g).map(|(_, k)| k.clone()).collect(),
                verify: None,
                final_list: VecDeque::new(),
                report: gr,
            });
        }
        on(Progress::Baseline { results: rep.baseline.clone(), groups: searches.iter().map(|s| s.report.clone()).collect() });

        // 3–4. Поиск
        let mut node_known = targets.iter().any(|t| t.id == "yt-node");
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                rep.cancelled = true;
                break;
            }
            if started.elapsed() > self.budget {
                rep.timed_out = true;
                break;
            }
            let mut picks: Vec<(usize, Pick)> = Vec::new();
            for (i, s) in searches.iter_mut().enumerate() {
                if let Some(p) = s.next(self.catalog) {
                    picks.push((i, p));
                }
            }
            if picks.is_empty() {
                break;
            }
            rep.runs += 1;
            let strategies: Vec<(Group, Strategy)> = picks
                .iter()
                .map(|(i, p)| {
                    let s = &searches[*i];
                    (s.group, match p {
                        Pick::New(st) => st.clone(),
                        Pick::Verify(k) => s.report.tried[*k].strategy.clone(),
                    })
                })
                .collect();
            let outcomes = self.run_step(engine, &searches, &picks, &strategies, &ips).await;

            let mut live = Vec::new();
            for ((i, pick), mut o) in picks.into_iter().zip(outcomes) {
                // Видеосервер YouTube узнаётся из ответа redirector, когда он открылся.
                if searches[i].group == Group::Youtube && !node_known {
                    if let Some((node, list)) = live_node(&o.results).await {
                        ips.insert(node.host.clone(), list);
                        searches[i].targets.push(node);
                    }
                    // Второй раз не ищем: ответ для этой сети тот же.
                    node_known = node_from(&o.results).is_some();
                }
                o.stage = searches[i].phase.title().into();
                let s = &mut searches[i];
                match pick {
                    Pick::New(_) => s.on_new(o.clone()),
                    Pick::Verify(k) => s.on_verify(k, o.clone()),
                }
                live.push((i, o));
            }
            on(Progress::Step {
                run: rep.runs,
                elapsed: started.elapsed().as_secs(),
                budget: self.budget.as_secs(),
                groups: searches
                    .iter()
                    .enumerate()
                    .map(|(i, s)| s.live(live.iter().find(|(j, _)| *j == i).map(|(_, o)| o.clone())))
                    .collect(),
            });
        }
        engine.stop().await;

        for mut s in searches {
            if s.phase != Phase::Done {
                s.finish();
            }
            rep.groups.push(s.report);
        }
        self.done(rep, started, &mut on)
    }

    fn done<F: FnMut(Progress)>(&self, mut rep: Report, started: Instant, on: &mut F) -> Report {
        rep.seconds = started.elapsed().as_secs();
        on(Progress::Done { report: rep.clone() });
        rep
    }

    /// Аргументы для шага подбора: кандидаты ищущих групп + закреплённые стратегии остальных.
    fn args(&self, candidates: &[(Group, Strategy)]) -> Vec<String> {
        let mut opts = self.opts.clone();
        opts.testing = true;
        let mut profiles: Vec<(Group, &Strategy)> = candidates.iter().map(|(g, s)| (*g, s)).collect();
        for (g, s) in &self.fixed {
            if !candidates.iter().any(|(c, _)| c == g) {
                profiles.push((*g, s));
            }
        }
        profiles.sort_by_key(|(g, _)| *g);
        build_args(&self.paths, &profiles, &opts)
    }

    async fn run_step<E: Engine>(
        &self,
        engine: &mut E,
        searches: &[Search],
        picks: &[(usize, Pick)],
        strategies: &[(Group, Strategy)],
        ips: &HashMap<String, Vec<IpAddr>>,
    ) -> Vec<CandidateOutcome> {
        if let Err(e) = engine.start(self.args(strategies)).await {
            engine.stop().await;
            if strategies.len() == 1 {
                return vec![error_outcome(&strategies[0].1, searches[picks[0].0].max(), e)];
            }
            // Сломалась одна из стратегий — проверяем каждую отдельно, чтобы
            // не наказать остальные группы.
            let mut out = Vec::new();
            for (k, (i, _)) in picks.iter().enumerate() {
                let one = std::slice::from_ref(&strategies[k]);
                out.push(match engine.start(self.args(one)).await {
                    Err(e) => error_outcome(&one[0].1, searches[*i].max(), e),
                    Ok(()) => self.score(&searches[*i], &one[0].1, ips).await,
                });
                engine.stop().await;
            }
            return out;
        }
        let groups: Vec<&Search> = picks.iter().map(|(i, _)| &searches[*i]).collect();
        let all: Vec<Target> = groups.iter().flat_map(|s| s.targets.iter().cloned()).collect();
        let results = measure(&all, ips, self.timeouts).await;
        engine.stop().await;
        groups
            .iter()
            .zip(strategies)
            .map(|(s, (_, st))| outcome(st, &s.targets, results.iter().filter(|r| r.group == s.group).cloned().collect()))
            .collect()
    }

    async fn score(&self, s: &Search, st: &Strategy, ips: &HashMap<String, Vec<IpAddr>>) -> CandidateOutcome {
        let results = measure(&s.targets, ips, self.timeouts).await;
        outcome(st, &s.targets, results)
    }

    /// Быстрая проверка групп при работающем движке (для самовосстановления).
    pub async fn check(&self) -> Vec<ProbeResult> {
        let targets: Vec<Target> = self.targets.iter().filter(|t| self.groups.contains(&t.group)).cloned().collect();
        let ips = resolve_all(&targets).await;
        measure(&targets, &ips, self.timeouts).await
    }
}

/// Стало ли группе хуже, чем при подборе. Сравниваются только цели, которые есть в обоих
/// замерах: при подборе закрытые по IP адреса исключаются, а видеосервер YouTube
/// добавляется, и сравнение общих сумм давало бы ложную тревогу при каждой проверке.
pub fn degraded(group: Group, before: &[ProbeResult], now: &[ProbeResult], targets: &[Target]) -> bool {
    let (mut was, mut is) = (0, 0);
    for t in targets.iter().filter(|t| t.group == group) {
        let (Some(b), Some(n)) = (before.iter().find(|r| r.target == t.id), now.iter().find(|r| r.target == t.id)) else { continue };
        was += if b.ok { t.weight } else { 0 };
        is += if n.ok { t.weight } else { 0 };
    }
    is < was
}

fn node_from(results: &[ProbeResult]) -> Option<Target> {
    results.iter().find(|r| r.ok && r.target == "yt-video").and_then(|r| r.body.as_deref()).and_then(youtube_node_target)
}

/// Видеосервер, если он известен и до него есть соединение. Недоступный по IP узел в оценку
/// не берём: обход DPI его не откроет, и ни одна стратегия не набрала бы полный балл.
async fn live_node(results: &[ProbeResult]) -> Option<(Target, Vec<IpAddr>)> {
    let node = node_from(results)?;
    let ips = resolve(&node.host).await;
    let to = Duration::from_secs(3);
    let addr = std::net::SocketAddr::new(*ips.first()?, 443);
    matches!(tokio::time::timeout(to, tokio::net::TcpStream::connect(addr)).await, Ok(Ok(_))).then_some((node, ips))
}

fn error_outcome(s: &Strategy, max: u32, e: String) -> CandidateOutcome {
    CandidateOutcome {
        strategy: s.clone(), score: 0, min_score: 0, max_score: max, avg_ms: 0, runs: 1,
        stage: String::new(), results: vec![], error: Some(e),
    }
}

pub fn outcome(s: &Strategy, targets: &[Target], results: Vec<ProbeResult>) -> CandidateOutcome {
    let max: u32 = targets.iter().map(|t| t.weight).sum();
    let score: u32 = targets.iter().filter(|t| results.iter().any(|r| r.target == t.id && r.ok)).map(|t| t.weight).sum();
    let ok_ms: Vec<u64> = results.iter().filter(|r| r.ok).map(|r| r.ms).collect();
    let avg_ms = if ok_ms.is_empty() { 0 } else { ok_ms.iter().sum::<u64>() / ok_ms.len() as u64 };
    CandidateOutcome {
        strategy: s.clone(), score, min_score: score, max_score: max, avg_ms, runs: 1,
        stage: String::new(), results, error: None,
    }
}

async fn resolve_all(targets: &[Target]) -> HashMap<String, Vec<IpAddr>> {
    let mut hosts: Vec<String> = targets.iter().map(|t| t.host.clone()).collect();
    hosts.sort();
    hosts.dedup();
    join_all(hosts.into_iter().map(|h| async move {
        let v = resolve(&h).await;
        (h, v)
    }))
    .await
    .into_iter()
    .collect()
}

/// Проверить до трёх адресов сразу. Успех, если открылись все, до которых есть соединение.
async fn every_address(t: &Target, list: &[IpAddr], to: Timeouts) -> ProbeResult {
    let all = join_all(list.iter().take(3).map(|ip| probe_ip(t, *ip, to))).await;
    worst(all).unwrap_or_else(|| ProbeResult::failed(t, FailKind::Dns, "адрес не найден"))
}

fn worst(all: Vec<ProbeResult>) -> Option<ProbeResult> {
    let bad = all.iter().find(|r| !r.ok && r.kind != FailKind::Tcp);
    bad.or_else(|| all.iter().filter(|r| r.ok).max_by_key(|r| r.ms)).or(all.first()).cloned()
}

async fn measure(targets: &[Target], ips: &HashMap<String, Vec<IpAddr>>, to: Timeouts) -> Vec<ProbeResult> {
    join_all(targets.iter().map(|t| {
        let list = ips.get(&t.host).cloned().unwrap_or_default();
        async move {
            if t.every && list.len() > 1 {
                return every_address(t, &list, to).await;
            }
            let mut last = None;
            // До двух адресов: один узел CDN может быть недоступен сам по себе.
            for ip in list.iter().take(2) {
                let r = probe_ip(t, *ip, to).await;
                if r.ok {
                    return r;
                }
                // Блокировка по IP на первом адресе — пробуем второй; иначе
                // результат второго адреса скорее всего такой же.
                let tcp = r.kind == FailKind::Tcp;
                last = Some(r);
                if !tcp {
                    break;
                }
            }
            last.unwrap_or_else(|| ProbeResult::failed(t, FailKind::Dns, "адрес не найден"))
        }
    }))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(id: &str) -> Strategy {
        Strategy::new(id, id, &[], &["multisplit:pos=1".to_string()])
    }

    fn o(id: &str, score: u32, max: u32) -> CandidateOutcome {
        let mut c = outcome(&st(id), &[], vec![]);
        c.score = score;
        c.min_score = score;
        c.max_score = max;
        c
    }

    fn search() -> Search {
        Search {
            group: Group::Discord,
            targets: vec![],
            phase: Phase::Seeds,
            queue: generator::seeds().into(),
            keys: HashSet::new(),
            verify: None,
            final_list: VecDeque::new(),
            report: GroupReport { group: Some(Group::Discord), ..Default::default() },
        }
    }

    #[test]
    fn worst_address_decides() {
        let t = Target { every: true, ..crate::probe::default_targets()[3].clone() };
        let ok = ProbeResult { ok: true, kind: FailKind::None, ..ProbeResult::failed(&t, FailKind::None, "") };
        let (tcp, stall) = (ProbeResult::failed(&t, FailKind::Tcp, ""), ProbeResult::failed(&t, FailKind::Stall, ""));
        assert!(!worst(vec![ok.clone(), stall]).unwrap().ok);
        assert!(worst(vec![tcp.clone(), ok]).unwrap().ok, "один закрытый по IP адрес обходом не лечится");
        assert!(!worst(vec![tcp]).unwrap().ok);
        assert!(worst(vec![]).is_none());
    }

    #[test]
    fn rejected_strategy_is_not_offered_again() {
        let c = Catalog::embedded();
        let mut s = search();
        let bad = generator::seeds()[0].key();
        s.keys.insert(bad.clone());
        let mut n = 0;
        while let Some(Pick::New(x)) = s.next(&c) {
            assert_ne!(x.key(), bad);
            s.on_new(o(&x.id, 0, 5));
            n += 1;
        }
        assert!(n > 20);
    }

    #[test]
    fn full_candidate_is_verified_twice_then_found() {
        let c = Catalog::embedded();
        let mut s = search();
        let Some(Pick::New(first)) = s.next(&c) else { panic!() };
        s.on_new(o(&first.id, 5, 5));
        for _ in 0..2 {
            let Some(Pick::Verify(i)) = s.next(&c) else { panic!("ожидалась перепроверка") };
            s.on_verify(i, o(&first.id, 5, 5));
        }
        assert_eq!(s.phase, Phase::Done);
        assert_eq!(s.report.status, GroupStatus::Found);
        assert_eq!(s.report.best.as_ref().unwrap().id, first.id);
        assert!(s.next(&c).is_none());
    }

    #[test]
    fn flaky_candidate_is_dropped_and_search_continues() {
        let c = Catalog::embedded();
        let mut s = search();
        let Some(Pick::New(first)) = s.next(&c) else { panic!() };
        s.on_new(o(&first.id, 5, 5));
        let Some(Pick::Verify(i)) = s.next(&c) else { panic!() };
        s.on_verify(i, o(&first.id, 2, 5));
        assert!(matches!(s.next(&c), Some(Pick::New(_))));
        assert_eq!(s.report.tried[0].min_score, 2);
    }

    #[test]
    fn exhausted_search_picks_most_stable_partial() {
        let c = Catalog::embedded();
        let mut s = search();
        let mut n = 0;
        while let Some(p) = s.next(&c) {
            n += 1;
            assert!(n < 500, "поиск не заканчивается");
            match p {
                Pick::New(st) => {
                    let sc = if st.id == "dis-1-midsld" { 3 } else if st.id == "split-2" { 4 } else { 0 };
                    s.on_new(o(&st.id, sc, 5));
                }
                // split-2 при перепроверке нестабилен, dis-1-midsld стабилен
                Pick::Verify(i) => {
                    let id = s.report.tried[i].strategy.id.clone();
                    s.on_verify(i, o(&id, if id == "split-2" { 1 } else { 3 }, 5));
                }
            }
        }
        assert_eq!(s.report.status, GroupStatus::Partial);
        assert_eq!(s.report.best.as_ref().unwrap().id, "dis-1-midsld");
        // разведка + расширение + каталог + финальные перепроверки
        assert!(n > 30, "{n}");
    }

    #[test]
    fn proven_strategies_come_right_after_seeds() {
        let c = Catalog::embedded();
        let mut s = search();
        let mut ids = Vec::new();
        while let Some(Pick::New(st)) = s.next(&c) {
            s.on_new(o(&st.id, 0, 5));
            ids.push(st.id);
        }
        let n = generator::seeds().len();
        assert!(!ids[..n].iter().any(|i| i.starts_with("fs-")));
        assert!(ids[n].starts_with("fs-"), "{}", ids[n]);
    }

    #[test]
    fn heal_compares_only_common_targets() {
        let all = crate::probe::default_targets();
        let r = |id: &str, g: Group, ok: bool| {
            let t = Target { id: id.into(), group: g, ..all[0].clone() };
            ProbeResult { ok, ..ProbeResult::failed(&t, FailKind::Tcp, "") }
        };
        use Group::*;
        // telegram.org закрыт по IP и при подборе исключён: его неудача сейчас — не поломка.
        let before = vec![r("tg-web", Telegram, true), r("tg-ws2", Telegram, true)];
        let now = vec![r("tg-site", Telegram, false), r("tg-web", Telegram, true), r("tg-ws2", Telegram, true)];
        assert!(!degraded(Telegram, &before, &now, &all));
        // Главная YouTube не открывалась и при подборе, видеосервер в быстрой проверке не участвует.
        let before = vec![r("yt-main", Youtube, false), r("yt-img", Youtube, true), r("yt-video", Youtube, true), r("yt-node", Youtube, true)];
        let now = vec![r("yt-main", Youtube, false), r("yt-img", Youtube, true), r("yt-video", Youtube, true)];
        assert!(!degraded(Youtube, &before, &now, &all));
        let now = vec![r("yt-main", Youtube, false), r("yt-img", Youtube, false), r("yt-video", Youtube, true)];
        assert!(degraded(Youtube, &before, &now, &all));
    }

    struct FakeEngine {
        started: Vec<Vec<String>>,
    }
    impl Engine for FakeEngine {
        async fn start(&mut self, args: Vec<String>) -> Result<(), String> {
            self.started.push(args);
            Err("winws2 не найден (тест)".into())
        }
        async fn stop(&mut self) {}
    }

    #[tokio::test]
    async fn engine_errors_are_reported_per_group() {
        let cat = Catalog::embedded();
        let d = Detector {
            catalog: &cat,
            targets: vec![],
            paths: EnginePaths { dir: "C:/E".into(), lists: "C:/L".into() },
            opts: BuildOptions::default(),
            timeouts: Timeouts::default(),
            cancel: Arc::new(AtomicBool::new(false)),
            budget: Duration::from_secs(60),
            groups: vec![Group::Youtube, Group::Discord],
            fixed: vec![(Group::Telegram, st("tg"))],
            prior: vec![],
            rejected: vec![],
        };
        let mut e = FakeEngine { started: vec![] };
        let mut a = search();
        a.group = Group::Youtube;
        let b = search();
        let searches = vec![a, b];
        let picks = vec![(0, Pick::New(st("a"))), (1, Pick::New(st("b")))];
        let strategies = vec![(Group::Youtube, st("a")), (Group::Discord, st("b"))];
        let out = d.run_step(&mut e, &searches, &picks, &strategies, &HashMap::new()).await;
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|o| o.error.is_some()));
        // общий запуск + по одному на группу
        assert_eq!(e.started.len(), 3);
        assert!(e.started[0].iter().any(|a| a == "--wf-priority=2000"));
        assert!(e.started[0].iter().any(|a| a.ends_with("telegram.txt")), "закреплённая стратегия Telegram должна остаться");
    }
}
