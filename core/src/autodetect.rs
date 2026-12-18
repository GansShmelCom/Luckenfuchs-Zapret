//! Автоподбор стратегии.
//!
//! 1. Адреса целей разрешаются через DNS-over-HTTPS (у провайдера DNS может врать).
//! 2. Проверка без обхода: если всё и так открывается, подбирать нечего.
//! 3. Стратегии перебираются по порядку каталога. Для каждой запускается
//!    winws2, все цели проверяются параллельно, winws2 останавливается.
//! 4. Первая стратегия, открывшая всё, проверяется повторно и выбирается.
//!    Если такой нет — выбирается лучшая по сумме весов, при равенстве — быстрее.

use crate::args::{build_args, BuildOptions, EnginePaths};
use crate::catalog::{Catalog, Strategy};
use crate::probe::{dns_check, probe_ip, resolve, DnsCheck, ProbeResult, Target, Timeouts};
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Управление процессом winws2. Реализация в приложении — настоящий процесс,
/// в тестах — заглушка.
pub trait Engine {
    /// Запустить движок с аргументами и дождаться готовности.
    /// Ошибка, если процесс сразу завершился (например, неверные аргументы).
    fn start(&mut self, args: Vec<String>) -> impl std::future::Future<Output = Result<(), String>> + Send;
    fn stop(&mut self) -> impl std::future::Future<Output = ()> + Send;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategyOutcome {
    pub id: String,
    pub name: String,
    pub score: u32,
    pub max_score: u32,
    pub avg_ms: u64,
    pub results: Vec<ProbeResult>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Progress {
    Dns { checks: Vec<DnsCheck> },
    Baseline { outcome: StrategyOutcome },
    Strategy { index: usize, total: usize, outcome: StrategyOutcome },
    Verifying { id: String },
    Done { report: Report },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Report {
    pub dns: Vec<DnsCheck>,
    pub baseline: Option<StrategyOutcome>,
    pub tried: Vec<StrategyOutcome>,
    /// id выбранной стратегии. None — ничего не помогло (или обход не нужен).
    pub best: Option<String>,
    /// Без обхода всё открылось.
    pub not_needed: bool,
    pub cancelled: bool,
    /// Ни одна цель не разрешилась в адрес: нет интернета или DNS.
    pub no_network: bool,
}

pub struct Detector<'a> {
    pub catalog: &'a Catalog,
    pub targets: Vec<Target>,
    pub paths: EnginePaths,
    pub opts: BuildOptions,
    pub timeouts: Timeouts,
    pub cancel: Arc<AtomicBool>,
}

impl<'a> Detector<'a> {
    pub fn max_score(&self) -> u32 {
        self.targets.iter().map(|t| t.weight).sum()
    }

    pub async fn run<E: Engine, F: FnMut(Progress)>(&self, engine: &mut E, mut on: F) -> Report {
        let mut rep = Report::default();

        // 1. DNS
        let hosts: Vec<String> = self.targets.iter().map(|t| t.host.clone()).collect();
        let resolved = join_all(hosts.iter().map(|h| async move { (h.clone(), resolve(h).await) })).await;
        let ips: HashMap<String, Vec<IpAddr>> = resolved.into_iter().collect();
        rep.dns = join_all(["www.youtube.com", "discord.com"].iter().map(|h| dns_check(h))).await;
        on(Progress::Dns { checks: rep.dns.clone() });
        if ips.values().all(|v| v.is_empty()) {
            rep.no_network = true;
            on(Progress::Done { report: rep.clone() });
            return rep;
        }

        // 2. Без обхода
        engine.stop().await;
        let base = self.measure("baseline", "Без обхода", &ips).await;
        rep.baseline = Some(base.clone());
        on(Progress::Baseline { outcome: base.clone() });
        if base.score == base.max_score {
            rep.not_needed = true;
            on(Progress::Done { report: rep.clone() });
            return rep;
        }

        // 3. Перебор
        let total = self.catalog.strategies.len();
        for (i, s) in self.catalog.strategies.iter().enumerate() {
            if self.cancel.load(Ordering::Relaxed) {
                rep.cancelled = true;
                break;
            }
            let mut outcome = self.try_strategy(engine, s, &ips).await;
            on(Progress::Strategy { index: i, total, outcome: outcome.clone() });

            if outcome.error.is_none() && outcome.score == outcome.max_score {
                // 4. Повторная проверка, чтобы не выбрать случайно повезшую стратегию
                on(Progress::Verifying { id: s.id.clone() });
                let again = self.try_strategy(engine, s, &ips).await;
                if again.score == again.max_score {
                    outcome.avg_ms = (outcome.avg_ms + again.avg_ms) / 2;
                    rep.tried.push(outcome);
                    rep.best = Some(s.id.clone());
                    break;
                }
                outcome.score = outcome.score.min(again.score);
            }
            rep.tried.push(outcome);
        }
        engine.stop().await;

        if rep.best.is_none() {
            rep.best = rep
                .tried
                .iter()
                .filter(|o| o.error.is_none() && o.score > base.score)
                .max_by(|a, b| a.score.cmp(&b.score).then(b.avg_ms.cmp(&a.avg_ms)))
                .map(|o| o.id.clone());
        }
        on(Progress::Done { report: rep.clone() });
        rep
    }

    async fn try_strategy<E: Engine>(&self, engine: &mut E, s: &Strategy, ips: &HashMap<String, Vec<IpAddr>>) -> StrategyOutcome {
        if let Err(e) = engine.start(self.args_testing(s)).await {
            engine.stop().await;
            return StrategyOutcome {
                id: s.id.clone(), name: s.name.clone(), score: 0, max_score: self.max_score(),
                avg_ms: 0, results: vec![], error: Some(e),
            };
        }
        let res = self.measure(&s.id, &s.name, ips).await;
        engine.stop().await;
        res
    }

    fn args_testing(&self, s: &Strategy) -> Vec<String> {
        let mut opts = self.opts.clone();
        opts.testing = true;
        build_args(&self.paths, s, &opts)
    }

    async fn measure(&self, id: &str, name: &str, ips: &HashMap<String, Vec<IpAddr>>) -> StrategyOutcome {
        let to = self.timeouts;
        let results: Vec<ProbeResult> = join_all(self.targets.iter().map(|t| {
            let list = ips.get(&t.host).cloned().unwrap_or_default();
            async move {
                let mut last = None;
                // До двух адресов: один узел CDN может быть недоступен сам по себе.
                for ip in list.iter().take(2) {
                    let r = probe_ip(t, *ip, to).await;
                    if r.ok {
                        return r;
                    }
                    last = Some(r);
                }
                last.unwrap_or(ProbeResult {
                    target: t.id.clone(), group: t.group.clone(), ok: false, ms: 0, bytes: 0,
                    status: None, error: Some("адрес не найден".into()),
                })
            }
        }))
        .await;

        let score: u32 = self.targets.iter().zip(&results).filter(|(_, r)| r.ok).map(|(t, _)| t.weight).sum();
        let ok_ms: Vec<u64> = results.iter().filter(|r| r.ok).map(|r| r.ms).collect();
        let avg_ms = if ok_ms.is_empty() { 0 } else { ok_ms.iter().sum::<u64>() / ok_ms.len() as u64 };
        StrategyOutcome {
            id: id.into(), name: name.into(), score, max_score: self.max_score(), avg_ms, results, error: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeEngine { started: Vec<Vec<String>> }
    impl Engine for FakeEngine {
        async fn start(&mut self, args: Vec<String>) -> Result<(), String> {
            self.started.push(args);
            Err("winws2 не найден (тест)".into())
        }
        async fn stop(&mut self) {}
    }

    #[tokio::test]
    async fn engine_errors_are_reported_not_fatal() {
        let cat = Catalog::embedded();
        let d = Detector {
            catalog: &cat,
            targets: vec![],
            paths: EnginePaths { dir: "C:/E".into(), hostlist: "C:/E/l.txt".into() },
            opts: BuildOptions::default(),
            timeouts: Timeouts::default(),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let mut e = FakeEngine { started: vec![] };
        let ips = HashMap::new();
        let o = d.try_strategy(&mut e, &cat.strategies[0], &ips).await;
        assert!(o.error.is_some());
        assert!(e.started[0].iter().any(|a| a == "--wf-priority=2000"));
    }
}
