#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod apps;
mod engine;
mod system;

use engine::WinwsEngine;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use system::{Game, GameMode, Settings, VideoMode};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tokio::sync::Mutex;
use zcore::args::{build_args, BuildOptions, EnginePaths};
use zcore::autodetect::{degraded, outcome, Detector, Engine, GroupReport, GroupStatus, Progress, Report};
use zcore::catalog::{Catalog, Strategy};
use zcore::lists::{normalize, Group, SERVICES};
use zcore::generator;
use zcore::probe::{check_site, SiteCheck, targets_with, FailKind, ProbeResult, Target, Timeouts};
use zcore::tgproxy::{Route, TgProxy};

/// Полный подбор: до 10 минут.
const DETECT_BUDGET: Duration = Duration::from_secs(10 * 60);
/// Переподбор одной группы при самовосстановлении.
const HEAL_BUDGET: Duration = Duration::from_secs(6 * 60);
/// Как часто проверять, что обход ещё работает.
const HEAL_EVERY: Duration = Duration::from_secs(12 * 60);

type Log = Arc<std::sync::Mutex<std::collections::VecDeque<String>>>;

struct AppState {
    engine: Mutex<WinwsEngine>,
    /// Журнал winws2 отдельно от движка: во время подбора движок занят.
    log: Log,
    settings: Mutex<Settings>,
    report: Mutex<Option<Report>>,
    catalog: Catalog,
    paths: EnginePaths,
    /// Ошибка установки файлов движка, если была.
    setup_error: Option<String>,
    detecting: AtomicBool,
    cancel: Arc<AtomicBool>,
    tg: Mutex<Option<TgProxy>>,
    /// Итог последней проверки маршрутов Telegram: (напрямую, через Cloudflare).
    tg_routes: std::sync::Mutex<Option<(bool, bool)>>,
    /// Метки времени TCP уже разрешены в этом запуске.
    timestamps: AtomicBool,
    /// Запущенная программа из списка «Игры», из-за которой обход ослаблен или остановлен.
    game: std::sync::Mutex<Option<Game>>,
    /// Найденное обновление.
    update: Mutex<Option<tauri_plugin_updater::Update>>,
    updating: AtomicBool,
}

impl AppState {
    fn game(&self) -> Option<Game> {
        self.game.lock().unwrap().clone()
    }
    fn paused(&self) -> bool {
        self.game().is_some_and(|g| g.mode == GameMode::Off)
    }
    fn log(&self, line: impl Into<String>) {
        engine::push(&self.log, line.into());
    }
}

#[derive(Serialize, Clone)]
struct ServiceView {
    id: &'static str,
    title: &'static str,
    note: &'static str,
    group: Group,
    on: bool,
}

#[derive(Serialize, Clone)]
struct GroupView {
    id: Group,
    title: &'static str,
    on: bool,
    /// Стратегия, которая сейчас используется.
    strategy: Option<String>,
    strategy_id: Option<String>,
    /// Итог последнего подбора для группы.
    status: Option<GroupStatus>,
    score: u32,
    max_score: u32,
}

#[derive(Serialize, Clone)]
struct TgView {
    running: bool,
    enabled: bool,
    link: String,
    port: u16,
    /// Сколько соединений Telegram открыто сейчас и было всего.
    active: u32,
    total: u32,
    down: u64,
    via_cf: bool,
    /// Проверка маршрутов: None — ещё не проверяли.
    direct_ok: Option<bool>,
    cf_ok: Option<bool>,
}

#[derive(Serialize, Clone)]
struct StateView {
    running: bool,
    detecting: bool,
    groups: Vec<GroupView>,
    settings: Settings,
    services: Vec<ServiceView>,
    /// Игра, из-за которой обход сейчас ослаблен или на паузе.
    game: Option<Game>,
    /// Версия найденного обновления.
    update: Option<String>,
    updating: bool,
    tg: TgView,
    dns_spoofed: bool,
    dns_secure: bool,
    dns_title: Option<&'static str>,
    video_mode_on: bool,
    has_report: bool,
    catalog_updated: String,
    setup_error: Option<String>,
    version: String,
}

fn opts(s: &Settings, video: bool) -> BuildOptions {
    BuildOptions { quic: s.quic, discord_voice: s.discord_voice, youtube_ws: video, testing: false }
}

/// Результаты целей текущей стратегии группы из последнего отчёта.
fn known_results<'a>(rep: Option<&'a Report>, s: &Settings, g: Group) -> Option<&'a [ProbeResult]> {
    let cur = s.strategies.get(&g)?;
    rep?.group(g)?.tried.iter().find(|o| o.strategy.key() == cur.key()).map(|o| o.results.as_slice())
}

/// Нужен ли отдельный режим для видеосерверов YouTube. «Авто»: нужен, если подобранная
/// стратегия не открыла видеосервер или мы не смогли его проверить.
fn video_mode(s: &Settings, rep: Option<&Report>) -> bool {
    match s.video_mode {
        _ if !s.on(Group::Youtube) => false,
        VideoMode::On => s.strategies.contains_key(&Group::Youtube),
        VideoMode::Off => false,
        VideoMode::Auto => {
            s.strategies.contains_key(&Group::Youtube)
                && !known_results(rep, s, Group::Youtube).is_some_and(|r| r.iter().any(|r| r.target == "yt-node" && r.ok))
        }
    }
}

async fn view(app: &AppHandle, st: &AppState) -> StateView {
    // Во время подбора движок занят надолго — не ждём его.
    let running = match st.engine.try_lock() {
        Ok(mut e) => e.is_running(),
        Err(_) => false,
    };
    let mut settings = st.settings.lock().await.clone();
    let report = st.report.lock().await;
    let groups = Group::ALL
        .iter()
        .map(|g| {
            let cur = settings.strategies.get(g);
            let gr = report.as_ref().and_then(|r| r.group(*g));
            let tried = cur.and_then(|c| gr.and_then(|gr| gr.tried.iter().find(|o| o.strategy.key() == c.key())));
            GroupView {
                id: *g,
                title: g.title(),
                on: settings.on(*g),
                strategy: cur.map(|s| s.name.clone()),
                strategy_id: cur.map(|s| s.id.clone()),
                status: gr.map(|r| r.status),
                score: tried.map(|o| o.min_score.min(o.score)).or(gr.map(|r| r.best_score)).unwrap_or(0),
                max_score: tried.map(|o| o.max_score).or(gr.map(|r| r.max_score)).unwrap_or(0),
            }
        })
        .collect();
    let tg_stats = st.tg.lock().await.as_ref().map(|p| p.stats.clone());
    let tg_running = tg_stats.is_some();
    let tg_stats = tg_stats.unwrap_or_default();
    let routes = *st.tg_routes.lock().unwrap();
    let link = zcore::tgproxy::link(settings.tg_port, &settings.tg_secret());
    StateView {
        running,
        detecting: st.detecting.load(Ordering::Relaxed),
        groups,
        tg: TgView { running: tg_running, enabled: settings.telegram_proxy, link, port: settings.tg_port,
            active: tg_stats.active.load(Ordering::Relaxed),
            total: tg_stats.total.load(Ordering::Relaxed),
            down: tg_stats.down.load(Ordering::Relaxed),
            via_cf: tg_stats.via_cf.load(Ordering::Relaxed),
            direct_ok: routes.map(|r| r.0),
            cf_ok: routes.map(|r| r.1),
        },
        dns_spoofed: report.as_ref().map(|r| r.dns_spoofed).unwrap_or(false),
        dns_secure: settings.dns_backup.is_some(),
        dns_title: settings.dns_backup.as_deref().map(system::dns_provider_title),
        video_mode_on: video_mode(&settings, report.as_ref()),
        has_report: report.is_some(),
        services: SERVICES.iter().map(|s| ServiceView { id: s.id, title: s.title, note: s.note, group: s.group, on: settings.service_on(s) }).collect(),
        game: st.game(),
        update: st.update.lock().await.as_ref().map(|u| u.version.clone()),
        updating: st.updating.load(Ordering::Relaxed),
        settings,
        catalog_updated: st.catalog.updated.clone(),
        setup_error: st.setup_error.clone(),
        version: app.package_info().version.to_string(),
    }
}

async fn notify(app: &AppHandle) {
    let st = app.state::<AppState>();
    let v = view(app, &st).await;
    update_tray(app, v.running, v.tg.running);
    let _ = app.emit("state", v);
}

fn profiles(s: &Settings) -> Vec<(Group, &Strategy)> {
    s.strategies.iter().filter(|(g, _)| s.on(**g)).map(|(g, st)| (*g, st)).collect()
}

/// Запустить обход со стратегиями из настроек.
async fn start_engine(app: &AppHandle) -> Result<(), String> {
    let st = app.state::<AppState>();
    if let Some(e) = &st.setup_error {
        return Err(e.clone());
    }
    let settings = st.settings.lock().await.clone();
    if profiles(&settings).is_empty() {
        return Err("Включать пока нечего. Нажмите «Подобрать заново» или включите сервисы на вкладке «Сайты».".into());
    }
    settings.write_lists()?;
    if st.paused() {
        st.engine.lock().await.stop().await; // вернётся сам, когда игра закроется
        return Ok(());
    }
    allow_timestamps(&st).await;
    let video = video_mode(&settings, st.report.lock().await.as_ref());
    let args = build_args(&st.paths, &profiles(&settings), &{
        let mut o = opts(&settings, video);
        o.discord_voice &= st.game().is_none();
        o
    });
    let mut eng = st.engine.lock().await;
    let own = eng.pid();
    let foreign = engine::foreign_instances(own);
    if !foreign.is_empty() {
        return Err(foreign_msg(&foreign));
    }
    eng.start(args).await
}

async fn allow_timestamps(st: &AppState) {
    if st.timestamps.swap(true, Ordering::SeqCst) {
        return;
    }
    match tauri::async_runtime::spawn_blocking(system::enable_tcp_timestamps).await {
        Ok(Ok(())) => st.log("> в Windows разрешены метки времени TCP: они нужны части стратегий"),
        Ok(Err(e)) => st.log(format!("> метки времени TCP включить не удалось ({e}), часть стратегий не подействует")),
        Err(_) => {}
    }
}

fn foreign_msg(f: &[(String, u32)]) -> String {
    let list: Vec<String> = f.iter().map(|(n, p)| format!("{n} (PID {p})")).collect();
    format!("Уже запущена другая программа обхода: {}. Закройте её или нажмите «Остановить чужие».", list.join(", "))
}

const BUSY: &str = "Идёт подбор стратегии. Дождитесь окончания или нажмите «Отменить».";

const PAUSED: &str = "Обход на паузе, пока запущена игра из вашего списка. Закройте её и попробуйте снова.";

#[tauri::command]
async fn get_state(app: AppHandle, st: State<'_, AppState>) -> Result<StateView, String> {
    Ok(view(&app, &st).await)
}

#[tauri::command]
async fn get_report(st: State<'_, AppState>) -> Result<Option<Report>, String> {
    Ok(st.report.lock().await.clone())
}

#[tauri::command]
async fn enable(app: AppHandle, st: State<'_, AppState>) -> Result<(), String> {
    if st.detecting.load(Ordering::SeqCst) {
        return Err(BUSY.into());
    }
    let r = start_engine(&app).await;
    {
        let mut s = st.settings.lock().await;
        s.enabled = r.is_ok();
        let _ = s.save();
    }
    notify(&app).await;
    r
}

#[tauri::command]
async fn disable(app: AppHandle, st: State<'_, AppState>) -> Result<(), String> {
    if st.detecting.load(Ordering::SeqCst) {
        return Err(BUSY.into());
    }
    st.engine.lock().await.stop().await;
    {
        let mut s = st.settings.lock().await;
        s.enabled = false;
        let _ = s.save();
    }
    notify(&app).await;
    Ok(())
}

/// Выбрать вручную одну из проверенных стратегий группы (из последнего отчёта).
#[tauri::command]
async fn select_strategy(app: AppHandle, st: State<'_, AppState>, group: Group, id: String) -> Result<(), String> {
    if st.detecting.load(Ordering::SeqCst) {
        return Err(BUSY.into());
    }
    let strategy = {
        let rep = st.report.lock().await;
        rep.as_ref()
            .and_then(|r| r.group(group))
            .and_then(|g| g.tried.iter().find(|o| o.strategy.id == id))
            .map(|o| o.strategy.clone())
            .or_else(|| st.catalog.get(&id).cloned())
            .ok_or("нет такой стратегии")?
    };
    strategy.validate()?;
    let was_running = st.engine.lock().await.is_running();
    {
        let mut s = st.settings.lock().await;
        s.strategies.insert(group, strategy);
        s.save()?;
    }
    let r = if was_running { start_engine(&app).await } else { Ok(()) };
    notify(&app).await;
    r
}

/// То, что приходит из формы настроек.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingsForm {
    autostart: bool,
    quic: bool,
    discord_voice: bool,
    self_heal: bool,
    auto_update: bool,
    video_mode: VideoMode,
    tg_route: Route,
    tg_cf_domain: String,
    tg_port: u16,
}

#[tauri::command]
async fn save_settings(app: AppHandle, st: State<'_, AppState>, form: SettingsForm) -> Result<(), String> {
    if st.detecting.load(Ordering::SeqCst) {
        return Err(BUSY.into());
    }
    let SettingsForm { autostart, quic, discord_voice, self_heal, auto_update, video_mode, tg_route, tg_cf_domain, tg_port } = form;
    if tg_port < 1024 {
        return Err("Порт прокси: число от 1024 до 65535.".into());
    }
    let tg_cf_domain = match tg_cf_domain.trim() {
        "" => String::new(),
        d => zcore::lists::normalize(d).ok_or("Домен Cloudflare записан неверно. Пример: example.com")?,
    };
    let autostart_changed;
    let tg_changed;
    {
        let mut s = st.settings.lock().await;
        tg_changed = (s.tg_route, &s.tg_cf_domain, s.tg_port) != (tg_route, &tg_cf_domain, tg_port);
        s.tg_route = tg_route;
        s.tg_cf_domain = tg_cf_domain;
        s.tg_port = tg_port;
        s.video_mode = video_mode;
        autostart_changed = s.autostart != autostart;
        s.autostart = autostart;
        s.quic = quic;
        s.discord_voice = discord_voice;
        s.self_heal = self_heal;
        s.auto_update = auto_update;
        s.save()?;
        s.write_lists()?;
    }
    if autostart_changed {
        if let Err(e) = system::set_autostart(autostart) {
            let mut s = st.settings.lock().await;
            s.autostart = !autostart;
            let _ = s.save();
            notify(&app).await;
            return Err(e);
        }
    }
    let was_on = st.engine.lock().await.is_running();
    let mut r = if was_on { start_engine(&app).await } else { Ok(()) }; // новые списки и опции
    if tg_changed {
        *st.tg_routes.lock().unwrap() = None;
        let old = st.tg.lock().await.take();
        if let Some(p) = old {
            p.stop();
            drop(p);
            tokio::time::sleep(Duration::from_millis(200)).await; // порт освобождается не мгновенно
            r = r.and(tg_start(&st).await);
        }
    }
    notify(&app).await;
    r
}

// ---------------- сайты, исключения, игры ----------------

/// Изменить списки, сохранить и сразу применить, если обход включён.
async fn change_lists(app: &AppHandle, f: impl FnOnce(&mut Settings)) -> Result<(), String> {
    let st = app.state::<AppState>();
    if st.detecting.load(Ordering::SeqCst) {
        return Err(BUSY.into());
    }
    let on = {
        let mut s = st.settings.lock().await;
        f(&mut s);
        s.save()?;
        s.write_lists()?;
        s.enabled && !profiles(&s).is_empty()
    };
    let r = if on {
        start_engine(app).await
    } else {
        st.engine.lock().await.stop().await;
        Ok(())
    };
    notify(app).await;
    r
}

#[tauri::command]
async fn set_service(app: AppHandle, id: String, on: bool) -> Result<(), String> {
    if !SERVICES.iter().any(|s| s.id == id) {
        return Err("нет такого сервиса".into());
    }
    change_lists(&app, |s| {
        s.services.insert(id, on);
    })
    .await
}

#[derive(serde::Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum SiteList {
    /// Открывать через обход.
    Bypass,
    /// Никогда не трогать.
    Exclude,
}

/// Добавить сайты в список. Можно несколько сразу. Возвращает то, что не похоже на адрес.
#[tauri::command]
async fn add_sites(app: AppHandle, list: SiteList, text: String) -> Result<Vec<String>, String> {
    let (mut good, mut bad) = (Vec::new(), Vec::new());
    for w in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|w| !w.is_empty()) {
        // «www.» убираем: правило для домена действует и на все его поддомены.
        match normalize(w).map(|d| d.strip_prefix("www.").map(String::from).unwrap_or(d)) {
            Some(d) => good.push(d),
            None => bad.push(w.to_string()),
        }
    }
    if good.is_empty() {
        return Err("Не похоже на адрес сайта. Пример: instagram.com".into());
    }
    change_lists(&app, |s| {
        let (to, from) = if list == SiteList::Bypass { (&mut s.custom_domains, &mut s.exclude) } else { (&mut s.exclude, &mut s.custom_domains) };
        from.retain(|d| !good.contains(d));
        for d in good {
            if !to.contains(&d) {
                to.push(d);
            }
        }
    })
    .await?;
    Ok(bad)
}

#[tauri::command]
async fn remove_site(app: AppHandle, list: SiteList, domain: String) -> Result<(), String> {
    change_lists(&app, |s| {
        let l = if list == SiteList::Bypass { &mut s.custom_domains } else { &mut s.exclude };
        l.retain(|d| *d != domain);
    })
    .await
}

#[derive(Serialize)]
struct SiteView {
    #[serde(flatten)]
    check: SiteCheck,
    /// Сайт есть в списках и обход сейчас работает: результат получен через него.
    via_bypass: bool,
    listed: bool,
    excluded: bool,
}

#[tauri::command]
async fn test_site(st: State<'_, AppState>, url: String) -> Result<SiteView, String> {
    if st.detecting.load(Ordering::SeqCst) {
        return Err(BUSY.into());
    }
    let host = normalize(&url).ok_or("Не похоже на адрес сайта. Пример: instagram.com")?;
    let (listed, excluded, other) = {
        let s = st.settings.lock().await;
        (s.covered(&host), zcore::lists::covers(&s.exclude, &host), !profiles(&s).is_empty())
    };
    let running = st.engine.lock().await.is_running();
    Ok(SiteView { check: check_site(&host).await, via_bypass: listed && running && other, listed, excluded })
}

#[tauri::command]
async fn list_apps() -> Result<Vec<apps::AppWindow>, String> {
    tauri::async_runtime::spawn_blocking(apps::windows).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_game(app: AppHandle, st: State<'_, AppState>, exe: String, mode: Option<GameMode>) -> Result<(), String> {
    let exe = apps::exe_name(&exe).ok_or("Нужно имя файла программы. Пример: cs2.exe")?;
    {
        let mut s = st.settings.lock().await;
        let same = |g: &Game| g.exe.to_lowercase() == exe.to_lowercase();
        match mode {
            None => s.games.retain(|g| !same(g)),
            Some(m) => match s.games.iter_mut().find(|g| same(g)) {
                Some(g) => g.mode = m,
                None => s.games.push(Game { exe, mode: m }),
            },
        }
        s.save()?;
    }
    watch_games_once(&app).await;
    notify(&app).await;
    Ok(())
}

/// Посмотреть, не запустилась ли или не закрылась ли игра, и переключить обход.
async fn watch_games_once(app: &AppHandle) {
    let st = app.state::<AppState>();
    if st.detecting.load(Ordering::SeqCst) {
        return;
    }
    let (games, enabled) = {
        let s = st.settings.lock().await;
        (s.games.clone(), s.enabled)
    };
    let now = if games.is_empty() {
        None
    } else {
        let run: Vec<String> = tauri::async_runtime::spawn_blocking(apps::running).await.unwrap_or_default().into_iter().map(|(_, n)| n.to_lowercase()).collect();
        games.into_iter().filter(|g| run.contains(&g.exe.to_lowercase())).max_by_key(|g| g.mode)
    };
    {
        let mut cur = st.game.lock().unwrap();
        if *cur == now {
            return;
        }
        *cur = now.clone();
    }
    st.log(match &now {
        Some(g) if g.mode == GameMode::Off => format!("> запущена {}: обход на паузе", g.exe),
        Some(g) => format!("> запущена {}: голосовой трафик не трогаю", g.exe),
        None => "> игра закрыта: обход работает как обычно".into(),
    });
    if enabled {
        if let Err(e) = start_engine(app).await {
            let _ = app.emit("error", e);
        }
    }
    notify(app).await;
}

/// Открыть чат поддержки в программе Telegram (сайт t.me у многих закрыт).
#[tauri::command]
fn open_support() -> Result<(), String> {
    system::open_url("tg://resolve?domain=panopticon88")
}

// ---------------- обновление ----------------

/// Установлена ли программа установщиком (рядом лежит uninstall.exe), а не запущена из папки.
fn installed() -> bool {
    std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join("uninstall.exe").exists())).unwrap_or(false)
}

/// Есть ли новая версия. None — установлена последняя.
#[tauri::command]
async fn check_update(app: AppHandle, st: State<'_, AppState>) -> Result<Option<String>, String> {
    use tauri_plugin_updater::UpdaterExt;
    let up = app.updater().map_err(|e| e.to_string())?;
    let found = up.check().await.map_err(|e| {
        st.log(format!("> проверка обновлений: {e}"));
        "Не удалось проверить обновления. Возможно, GitHub сейчас недоступен, попробуйте позже.".to_string()
    })?;
    let v = found.as_ref().map(|u| u.version.clone());
    *st.update.lock().await = found;
    notify(&app).await;
    Ok(v)
}

/// Скачать обновление, проверить подпись, остановить обход и запустить установщик.
/// Установщик сам откроет новую версию; включённый обход включится снова.
#[tauri::command]
async fn install_update(app: AppHandle, st: State<'_, AppState>) -> Result<(), String> {
    if st.detecting.load(Ordering::SeqCst) {
        return Err(BUSY.into());
    }
    let Some(up) = st.update.lock().await.clone() else { return Err("Обновлений нет.".into()) };
    if st.updating.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    notify(&app).await;
    st.log(format!("> скачиваю обновление {}", up.version));
    let r = match up.download(|_, _| {}, || {}).await {
        Ok(bytes) => {
            // Установщик завершает программу сразу: winws2 остался бы работать без хозяина.
            st.engine.lock().await.stop().await;
            if let Some(p) = st.tg.lock().await.take() {
                p.stop();
            }
            up.install(bytes)
        }
        Err(e) => Err(e),
    };
    st.updating.store(false, Ordering::SeqCst);
    if let Err(e) = r {
        st.log(format!("> обновление не установлено: {e}"));
        let (on, tg) = {
            let s = st.settings.lock().await;
            (s.enabled, s.telegram_proxy)
        };
        if on {
            let _ = start_engine(&app).await;
        }
        if tg {
            let _ = tg_start(&st).await;
        }
        notify(&app).await;
        return Err("Обновление не установилось, работает прежняя версия. Подробности в журнале.".into());
    }
    Ok(())
}

/// Проверять обновления раз в четыре часа. Сами ставим, только когда никому не мешаем:
/// окно спрятано, подбор не идёт и игра не запущена. Иначе на главной появляется кнопка.
async fn update_loop(app: AppHandle) {
    tokio::time::sleep(Duration::from_secs(45)).await;
    let mut n = 0u32;
    loop {
        let st = app.state::<AppState>();
        if st.settings.lock().await.auto_update {
            if n % 24 == 0 {
                let _ = check_update(app.clone(), app.state()).await;
            }
            let hidden = app.get_webview_window("main").map(|w| !w.is_visible().unwrap_or(true)).unwrap_or(true);
            let free = hidden && st.game().is_none() && !st.detecting.load(Ordering::SeqCst);
            // После неудачи ждём следующей проверки, а не повторяем каждые десять минут.
            if installed() && free && st.update.lock().await.is_some() && install_update(app.clone(), app.state()).await.is_err() {
                *st.update.lock().await = None;
            }
        }
        n = n.wrapping_add(1);
        tokio::time::sleep(Duration::from_secs(600)).await;
    }
}

fn detector<'a>(st: &'a AppState, settings: &Settings, groups: Vec<Group>, budget: Duration) -> Detector<'a> {
    let fixed = settings.strategies.iter().filter(|(g, _)| !groups.contains(g) && settings.on(**g)).map(|(g, s)| (*g, s.clone())).collect();
    Detector {
        catalog: &st.catalog,
        targets: targets_with(&settings.sites(), &settings.custom_domains),
        paths: st.paths.clone(),
        opts: opts(settings, false),
        timeouts: Timeouts::default(),
        cancel: st.cancel.clone(),
        budget,
        groups,
        fixed,
        prior: settings.strategies.iter().map(|(g, s)| (*g, s.clone())).collect(),
        rejected: settings.rejected.iter().flat_map(|(g, v)| v.iter().map(|k| (*g, k.clone()))).collect(),
    }
}

/// Записать итог подбора групп в настройки: лучшая стратегия — в работу,
/// «не нужен», «недоступно» и «не нашлось» — профиль группы убирается.
/// При самовосстановлении (`keep_failed`) прежняя стратегия остаётся, даже если лучшей
/// не нашлось: иначе группа выпала бы из следующих проверок навсегда.
async fn apply_report(st: &AppState, groups: &[GroupReport], keep_failed: bool) {
    let mut s = st.settings.lock().await;
    for gr in groups {
        let Some(g) = gr.group else { continue };
        match (&gr.best, gr.status) {
            (Some(best), GroupStatus::Found | GroupStatus::Partial) => {
                s.strategies.insert(g, best.clone());
            }
            (_, GroupStatus::Failed | GroupStatus::Unreachable) if keep_failed => {}
            (_, GroupStatus::NotNeeded | GroupStatus::Unreachable | GroupStatus::Failed) => {
                s.strategies.remove(&g);
                s.rejected.remove(&g); // в следующий раз пробуем всё с начала
            }
            _ => {}
        }
    }
    let _ = s.save();
}

/// Сколько стратегий проверить за одно нажатие «Попробовать другой способ».
const NEXT_LIMIT: usize = 15;

/// Кандидаты для группы по порядку: успешные из последнего подбора, проверенные, разведка.
fn candidates(st: &AppState, rep: Option<&Report>, g: Group, skip: &[String]) -> Vec<Strategy> {
    let mut seen = skip.to_vec();
    let good = rep.and_then(|r| r.group(g)).into_iter().flat_map(|r| &r.tried);
    let good = good.filter(|o| o.max_score > 0 && o.min_score == o.max_score).map(|o| o.strategy.clone());
    good.chain(generator::proven(&st.catalog, g))
        .chain(generator::seeds())
        .filter(|s| {
            let k = s.key();
            let new = !seen.contains(&k);
            seen.push(k);
            new
        })
        .collect()
}

/// Не хуже ли, чем было, и открылось ли всё, что открывалось полностью.
fn acceptable(g: Group, before: &[ProbeResult], now: &[ProbeResult], targets: &[Target]) -> bool {
    let full = !before.is_empty() && before.iter().all(|r| r.ok);
    now.iter().any(|r| r.ok) && !degraded(g, before, now, targets) && (!full || now.iter().all(|r| r.ok || r.kind == FailKind::Tcp))
}

/// Пользователь говорит, что сервис не открывается, хотя проверка пройдена: браузер или
/// программа ведут себя не совсем так, как проверка. Бракуем текущую стратегию и включаем
/// следующую, которая открывает не меньше.
#[tauri::command]
async fn next_strategy(app: AppHandle, st: State<'_, AppState>, group: Group) -> Result<String, String> {
    if st.paused() {
        return Err(PAUSED.into());
    }
    if st.detecting.swap(true, Ordering::SeqCst) {
        return Err(BUSY.into());
    }
    st.cancel.store(false, Ordering::SeqCst);
    notify(&app).await;
    let r = try_next(&app, &st, group).await;
    st.detecting.store(false, Ordering::SeqCst);
    notify(&app).await;
    r
}

async fn try_next(app: &AppHandle, st: &AppState, g: Group) -> Result<String, String> {
    let before = st.settings.lock().await.clone();
    let Some(old) = before.strategies.get(&g).cloned() else {
        return Err("Сначала подберите стратегию.".into());
    };
    let report = st.report.lock().await.clone();
    let known: Vec<ProbeResult> = known_results(report.as_ref(), &before, g).map(<[_]>::to_vec).unwrap_or_default();
    let mut rejected = before.rejected.get(&g).cloned().unwrap_or_default();
    if !rejected.contains(&old.key()) {
        rejected.push(old.key());
    }
    let mut list = candidates(st, report.as_ref(), g, &rejected);
    if list.is_empty() {
        rejected = vec![old.key()]; // перепробовали всё: начинаем круг заново
        list = candidates(st, report.as_ref(), g, &rejected);
    }
    for s in list.into_iter().take(NEXT_LIMIT) {
        if st.cancel.load(Ordering::SeqCst) {
            break;
        }
        {
            let mut cfg = st.settings.lock().await;
            cfg.strategies.insert(g, s.clone());
        }
        st.log(format!("> {}: пробую «{}»", g.title(), s.name));
        if let Err(e) = start_engine(app).await {
            st.log(format!("> не запустилась: {e}"));
            rejected.push(s.key());
            continue;
        }
        let cfg = st.settings.lock().await.clone();
        let mut det = detector(st, &cfg, vec![g], HEAL_BUDGET);
        if video_mode(&cfg, report.as_ref()) {
            det.targets.retain(|t| t.id != "yt-video");
        }
        let now = det.check().await;
        let targets: Vec<Target> = det.targets.iter().filter(|t| t.group == g).cloned().collect();
        drop(det);
        rejected.push(s.key());
        if !acceptable(g, &known, &now, &targets) {
            continue;
        }
        rejected.pop(); // подошла: бракованной станет, только если пользователь нажмёт ещё раз
        {
            let mut cfg = st.settings.lock().await;
            cfg.rejected.insert(g, rejected);
            cfg.enabled = true;
            cfg.save()?;
        }
        let mut rep = st.report.lock().await;
        if let Some(gr) = rep.as_mut().and_then(|r| r.groups.iter_mut().find(|r| r.group == Some(g))) {
            gr.tried.retain(|o| o.strategy.key() != s.key());
            let mut o = outcome(&s, &targets, now);
            o.stage = "другой способ".into();
            gr.tried.push(o);
        }
        if let Some(r) = rep.as_ref() {
            let _ = system::save_report(r);
        }
        st.log(format!("> {}: включена «{}»", g.title(), s.name));
        return Ok(s.name);
    }
    // Ничего не подошло: возвращаем как было, но помним, что уже пробовали.
    {
        let mut cfg = st.settings.lock().await;
        cfg.strategies.insert(g, old);
        cfg.rejected.insert(g, rejected);
        cfg.save()?;
    }
    if before.enabled {
        start_engine(app).await?;
    } else {
        st.engine.lock().await.stop().await;
    }
    if st.cancel.load(Ordering::SeqCst) {
        return Err("Отменено, прежний способ возвращён.".into());
    }
    Err("В этот раз другой рабочий способ не нашёлся, прежний возвращён. Нажмите ещё раз: программа продолжит со следующих.".into())
}

/// Проверка уже включённого обхода: при подборе командная строка немного другая
/// (например, без режима видео). Результат идёт в журнал.
async fn final_check(st: &AppState) {
    let cfg = st.settings.lock().await.clone();
    let groups: Vec<Group> = cfg.strategies.keys().copied().filter(|g| cfg.on(*g)).collect();
    let mut det = detector(st, &cfg, groups.clone(), HEAL_BUDGET);
    if video_mode(&cfg, st.report.lock().await.as_ref()) {
        det.targets.retain(|t| t.id != "yt-video"); // первое соединение обрывается намеренно
    }
    let now = det.check().await;
    for g in groups {
        let mine: Vec<&ProbeResult> = now.iter().filter(|r| r.group == g).collect();
        let bad: Vec<String> = mine.iter().filter(|r| !r.ok).map(|r| format!("{} ({})", r.target, r.error.as_deref().unwrap_or("?"))).collect();
        let tail = if bad.is_empty() { String::new() } else { format!("; не открылось: {}", bad.join(", ")) };
        st.log(format!("> контрольная проверка, {}: {} из {}{tail}", g.title(), mine.len() - bad.len(), mine.len()));
    }
}

#[tauri::command]
async fn autodetect(app: AppHandle, st: State<'_, AppState>) -> Result<(), String> {
    if let Some(e) = &st.setup_error {
        return Err(e.clone());
    }
    if st.paused() {
        return Err(PAUSED.into());
    }
    if st.detecting.swap(true, Ordering::SeqCst) {
        return Err("подбор уже идёт".into());
    }
    let own = st.engine.lock().await.pid();
    let foreign = engine::foreign_instances(own);
    if !foreign.is_empty() {
        st.detecting.store(false, Ordering::SeqCst);
        return Err(foreign_msg(&foreign));
    }
    st.cancel.store(false, Ordering::SeqCst);
    let settings = st.settings.lock().await.clone();
    if let Err(e) = settings.write_lists() {
        st.detecting.store(false, Ordering::SeqCst);
        return Err(e);
    }
    notify(&app).await;

    let app2 = app.clone();
    tauri::async_runtime::spawn(async move {
        let st = app2.state::<AppState>();
        st.log("> подбор стратегий для всех групп");
        let det = detector(&st, &settings, Group::ALL.into_iter().filter(|g| settings.on(*g)).collect(), DETECT_BUDGET);
        allow_timestamps(&st).await;
        let report = {
            let mut eng = st.engine.lock().await;
            let emitter = app2.clone();
            det.run(&mut *eng, move |p: Progress| {
                let _ = emitter.emit("autodetect", &p);
            })
            .await
        };
        drop(det);
        if report.cancelled {
            // Отменили: прежние стратегии и прежний отчёт остаются в силе.
            st.log("> подбор отменён, возвращаю прежние настройки");
        } else {
            if !report.no_network {
                apply_report(&st, &report.groups, false).await;
            }
            let _ = system::save_report(&report);
            st.log(format!("> подбор завершён за {} с, запусков движка: {}", report.seconds, report.runs));
            *st.report.lock().await = Some(report.clone());
        }
        st.detecting.store(false, Ordering::SeqCst);
        let has = !st.settings.lock().await.strategies.is_empty();
        if has {
            let r = start_engine(&app2).await;
            let mut s = st.settings.lock().await;
            s.enabled = r.is_ok();
            let _ = s.save();
            drop(s);
            match r {
                Ok(()) => {
                    notify(&app2).await;
                    final_check(&st).await;
                }
                Err(e) => {
                    let _ = app2.emit("error", e);
                }
            }
        }
        notify(&app2).await;
    });
    Ok(())
}

#[tauri::command]
fn cancel_autodetect(st: State<'_, AppState>) {
    st.cancel.store(true, Ordering::SeqCst);
}

#[tauri::command]
async fn stop_foreign(st: State<'_, AppState>) -> Result<usize, String> {
    let own = st.engine.lock().await.pid();
    let f = engine::foreign_instances(own);
    engine::kill_pids(&f.iter().map(|(_, p)| *p).collect::<Vec<_>>());
    Ok(f.len())
}

#[tauri::command]
async fn get_log(st: State<'_, AppState>) -> Result<Vec<String>, String> {
    let l = st.log.lock().unwrap();
    Ok(l.iter().cloned().collect())
}

// ---------------- Telegram ----------------

async fn tg_start(st: &AppState) -> Result<(), String> {
    let mut tg = st.tg.lock().await;
    if tg.is_some() {
        return Ok(());
    }
    let (port, secret, route, cf) = {
        let mut s = st.settings.lock().await;
        let secret = s.tg_secret();
        let _ = s.save();
        (s.tg_port, secret, s.tg_route, s.tg_cf_domain.clone())
    };
    let log = st.log.clone();
    let p = TgProxy::start(port, secret, route, &cf, Arc::new(move |l: String| engine::push(&log, l))).await?;
    *tg = Some(p);
    Ok(())
}

#[tauri::command]
async fn tg_set(app: AppHandle, st: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    let r = if enabled {
        tg_start(&st).await
    } else {
        if let Some(p) = st.tg.lock().await.take() {
            p.stop();
            st.log("[tg] прокси для Telegram остановлен");
        }
        Ok(())
    };
    {
        let mut s = st.settings.lock().await;
        s.telegram_proxy = enabled && r.is_ok();
        let _ = s.save();
    }
    notify(&app).await;
    r
}

/// Проверить, какие пути до Telegram открыты.
#[tauri::command]
async fn tg_test(app: AppHandle, st: State<'_, AppState>) -> Result<(), String> {
    let own = st.settings.lock().await.tg_cf_domain.clone();
    let r = zcore::tgproxy::test_routes(&own).await;
    st.log(format!("[tg] проверка маршрутов: напрямую — {}, Cloudflare — {}", if r.0 { "да" } else { "нет" }, if r.1 { "да" } else { "нет" }));
    *st.tg_routes.lock().unwrap() = Some(r);
    notify(&app).await;
    Ok(())
}

/// Включить прокси (если выключен) и открыть ссылку tg://proxy — Telegram Desktop
/// предложит подключиться.
#[tauri::command]
async fn tg_connect(app: AppHandle, st: State<'_, AppState>) -> Result<(), String> {
    tg_start(&st).await?;
    let link = {
        let mut s = st.settings.lock().await;
        s.telegram_proxy = true;
        let _ = s.save();
        zcore::tgproxy::link(s.tg_port, &s.tg_secret())
    };
    notify(&app).await;
    system::open_url(&link).map_err(|e| format!("Не удалось открыть Telegram ({e}). Установлен ли Telegram Desktop? Ссылку можно скопировать вручную."))
}

// ---------------- DNS ----------------

#[tauri::command]
async fn dns_secure(app: AppHandle, st: State<'_, AppState>, enable: bool) -> Result<String, String> {
    let msg = if enable {
        if st.settings.lock().await.dns_backup.is_some() {
            return Ok("Защищённый DNS уже включён.".into());
        }
        // Сначала убеждаемся, что сервер отвечает: иначе компьютер остался бы без DNS.
        let p = zcore::probe::working_dns().await.ok_or(
            "Провайдер закрыл шифрованный DNS Cloudflare и Google, переключать Windows опасно: сайты перестали бы открываться. DNS не изменён.",
        )?;
        let (backup, doh) = tauri::async_runtime::spawn_blocking(move || system::dns_enable(p)).await.map_err(|e| e.to_string())??;
        // И проверяем после: адреса должны находиться.
        let mut alive = false;
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if !zcore::probe::system_resolve("example.com").await.is_empty() {
                alive = true;
                break;
            }
        }
        if !alive {
            let b = backup.clone();
            tauri::async_runtime::spawn_blocking(move || system::dns_restore(&b)).await.map_err(|e| e.to_string())??;
            return Err(format!("С DNS {} сайты не находятся, вернул прежние настройки.", p.title));
        }
        let mut s = st.settings.lock().await;
        s.dns_backup = Some(backup);
        s.save()?;
        st.log(format!("> DNS сетевых адаптеров: {} ({}){}", p.v4[0], p.title, if doh { ", шифрование DoH" } else { "" }));
        if doh {
            format!("Включён DNS {} с шифрованием (DoH).", p.title)
        } else {
            format!("Включён DNS {}. Эта версия Windows не умеет шифровать DNS. Если сайты всё ещё не открываются, включите «Безопасный DNS» в настройках браузера.", p.title)
        }
    } else {
        let Some(backup) = st.settings.lock().await.dns_backup.clone() else {
            return Ok("DNS не менялся программой.".into());
        };
        tauri::async_runtime::spawn_blocking(move || system::dns_restore(&backup)).await.map_err(|e| e.to_string())??;
        let mut s = st.settings.lock().await;
        s.dns_backup = None;
        s.save()?;
        st.log("> DNS сетевых адаптеров возвращён как было");
        "DNS возвращён к прежним настройкам.".to_string()
    };
    notify(&app).await;
    Ok(msg)
}

// ---------------- самовосстановление ----------------

/// Раз в HEAL_EVERY проверяет группы с включённым обходом. Если группа
/// открывается хуже, чем при подборе, и это подтверждается через минуту,
/// для неё одной запускается переподбор; остальные группы продолжают работать.
async fn heal_loop(app: AppHandle) {
    tokio::time::sleep(Duration::from_secs(120)).await;
    loop {
        let st = app.state::<AppState>();
        if let Err(e) = heal_once(&app).await {
            st.log(format!("> самопроверка: {e}"));
        }
        tokio::time::sleep(HEAL_EVERY).await;
    }
}

async fn failing_groups(st: &AppState, settings: &Settings) -> Vec<Group> {
    let groups: Vec<Group> = settings.strategies.keys().copied().filter(|g| settings.on(*g)).collect();
    if groups.is_empty() {
        return vec![];
    }
    let rep = st.report.lock().await.clone();
    let mut det = detector(st, settings, groups.clone(), HEAL_BUDGET);
    if video_mode(settings, rep.as_ref()) {
        // В режиме для видео первое соединение к googlevideo намеренно обрывается:
        // проверка приняла бы это за поломку.
        det.targets.retain(|t| t.id != "yt-video");
    }
    let now = det.check().await;
    // Всё по нулям — скорее всего пропал интернет, а не сломался обход.
    if !now.iter().any(|r| r.ok) {
        return vec![];
    }
    groups.into_iter().filter(|g| known_results(rep.as_ref(), settings, *g).is_some_and(|b| degraded(*g, b, &now, &det.targets))).collect()
}

async fn heal_once(app: &AppHandle) -> Result<(), String> {
    let st = app.state::<AppState>();
    let settings = st.settings.lock().await.clone();
    if !settings.self_heal || st.game().is_some() || st.detecting.load(Ordering::SeqCst) || !st.engine.lock().await.is_running() {
        return Ok(());
    }
    let first = failing_groups(&st, &settings).await;
    if first.is_empty() {
        return Ok(());
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    let again = failing_groups(&st, &settings).await;
    let broken: Vec<Group> = first.into_iter().filter(|g| again.contains(g)).collect();
    if broken.is_empty() || st.detecting.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    let names: Vec<&str> = broken.iter().map(|g| g.title()).collect();
    st.log(format!("> самовосстановление: перестали открываться {}, подбираю заново", names.join(", ")));
    let _ = app.emit("heal", format!("Провайдер изменил блокировку: {}. Подбираю новую стратегию…", names.join(", ")));
    st.cancel.store(false, Ordering::SeqCst);
    notify(app).await;

    let det = detector(&st, &settings, broken.clone(), HEAL_BUDGET);
    let report = {
        let mut eng = st.engine.lock().await;
        let emitter = app.clone();
        det.run(&mut *eng, move |p: Progress| {
            let _ = emitter.emit("autodetect", &p);
        })
        .await
    };
    drop(det);
    if !report.cancelled {
        apply_report(&st, &report.groups, true).await;
        // Объединяем с прошлым отчётом: обновились только эти группы.
        let mut rep = st.report.lock().await;
        let merged = match rep.take() {
            Some(mut old) => {
                old.groups.retain(|g| !broken.iter().any(|b| Some(*b) == g.group));
                old.groups.extend(report.groups.clone());
                old.groups.sort_by_key(|g| g.group);
                old
            }
            None => report.clone(),
        };
        let _ = system::save_report(&merged);
        *rep = Some(merged);
    }
    st.detecting.store(false, Ordering::SeqCst);
    let r = start_engine(app).await;
    let ok: Vec<&str> = report.groups.iter().filter(|g| g.status == GroupStatus::Found).filter_map(|g| g.group.map(|g| g.title())).collect();
    let msg = if ok.len() == broken.len() {
        format!("Готово: {} снова работает.", ok.join(", "))
    } else {
        "Переподбор закончен, но полностью рабочая стратегия нашлась не для всех. Если сайты не открываются, запустите полный подбор или включите VPN.".to_string()
    };
    st.log(format!("> самовосстановление: {msg}"));
    let _ = app.emit("heal", msg);
    notify(app).await;
    r
}

// ---------------- трей ----------------

fn update_tray(app: &AppHandle, running: bool, tg: bool) {
    if let Some(tray) = app.tray_by_id("main") {
        let _ = tray.set_tooltip(Some(if running { "Lückenfuchs — обход включён" } else { "Lückenfuchs — выключен" }));
    }
    if let Some(item) = app.try_state::<TrayToggle>() {
        let _ = item.0.set_text(if running { "Выключить обход" } else { "Включить обход" });
        let _ = item.1.set_text(if tg { "Выключить прокси Telegram" } else { "Включить прокси Telegram" });
    }
}

struct TrayToggle(MenuItem<tauri::Wry>, MenuItem<tauri::Wry>);

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

async fn quit(app: AppHandle) {
    let st = app.state::<AppState>();
    st.cancel.store(true, Ordering::SeqCst);
    if let Some(p) = st.tg.lock().await.take() {
        p.stop();
    }
    st.engine.lock().await.stop().await;
    app.exit(0);
}

fn main() {
    let autostart = std::env::args().any(|a| a == "--autostart");

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(move |app| {
            let handle = app.handle().clone();
            let resources = app.path().resource_dir()?;
            let setup_error = system::install_engine(&resources).err().map(|e| format!("Файлы движка не установлены: {e}"));
            let mut settings = Settings::load();
            let _ = settings.tg_secret();
            let _ = settings.save();
            let _ = settings.write_lists();
            let paths = EnginePaths { dir: system::engine_dir(), lists: system::lists_dir() };
            let engine = WinwsEngine::new(paths.exe());
            if let Some(e) = &setup_error {
                engine.push_log(e.clone());
            }
            if settings.autostart && installed() {
                // После переименования или переустановки путь к программе мог измениться.
                if let Err(e) = system::set_autostart(true) {
                    engine.push_log(format!("> автозапуск: {e}"));
                }
            }
            let enabled_on_launch = settings.enabled;
            let tg_on_launch = settings.telegram_proxy;
            let log = engine.log.clone();
            app.manage(AppState {
                engine: Mutex::new(engine),
                log,
                settings: Mutex::new(settings),
                report: Mutex::new(system::load_report()),
                catalog: Catalog::embedded(),
                paths,
                setup_error,
                detecting: AtomicBool::new(false),
                cancel: Arc::new(AtomicBool::new(false)),
                tg: Mutex::new(None),
                tg_routes: std::sync::Mutex::new(None),
                timestamps: AtomicBool::new(false),
                game: std::sync::Mutex::new(None),
                update: Mutex::new(None),
                updating: AtomicBool::new(false),
            });

            // Трей
            let toggle = MenuItem::with_id(app, "toggle", "Включить обход", true, None::<&str>)?;
            let open = MenuItem::with_id(app, "open", "Открыть", true, None::<&str>)?;
            let exit = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
            let tg = MenuItem::with_id(app, "tg", "Включить прокси Telegram", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &toggle, &tg, &exit])?;
            app.manage(TrayToggle(toggle, tg));
            let mut tray = TrayIconBuilder::with_id("main")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("Lückenfuchs")
                .on_menu_event(|app, ev| match ev.id.as_ref() {
                    "open" => show_main(app),
                    "toggle" => {
                        let app = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let st = app.state::<AppState>();
                            let running = st.engine.lock().await.is_running();
                            let r = if running { disable(app.clone(), st).await } else { enable(app.clone(), st).await };
                            if let Err(e) = r {
                                show_main(&app);
                                let _ = app.emit("error", e);
                            }
                        });
                    }
                    "tg" => {
                        let app = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let st = app.state::<AppState>();
                            let on = st.tg.lock().await.is_some();
                            if let Err(e) = tg_set(app.clone(), st, !on).await {
                                show_main(&app);
                                let _ = app.emit("error", e);
                            }
                        });
                    }
                    "quit" => {
                        let app = app.clone();
                        tauri::async_runtime::spawn(quit(app));
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                        show_main(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;

            // Окно: при закрытии прячется в трей, обход продолжает работать.
            if let Some(w) = app.get_webview_window("main") {
                let w2 = w.clone();
                w.on_window_event(move |e| {
                    if let WindowEvent::CloseRequested { api, .. } = e {
                        api.prevent_close();
                        let _ = w2.hide();
                    }
                });
                if !autostart {
                    let _ = w.show();
                }
            }

            let h2 = handle.clone();
            tauri::async_runtime::spawn(async move {
                if tg_on_launch {
                    let st = h2.state::<AppState>();
                    if let Err(e) = tg_start(&st).await {
                        let _ = h2.emit("error", format!("Прокси для Telegram: {e}"));
                    }
                }
                if enabled_on_launch || autostart {
                    if let Err(e) = start_engine(&h2).await {
                        let _ = h2.emit("error", e);
                    }
                }
                notify(&h2).await;
            });
            let h3 = handle.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(4)).await;
                    watch_games_once(&h3).await;
                }
            });
            tauri::async_runtime::spawn(update_loop(handle.clone()));
            tauri::async_runtime::spawn(heal_loop(handle));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_state, get_report, enable, disable, select_strategy, next_strategy, save_settings,
            autodetect, cancel_autodetect, stop_foreign, get_log, tg_set, tg_test, tg_connect, dns_secure,
            set_service, add_sites, remove_site, test_site, list_apps, set_game, check_update, install_update, open_support
        ])
        .build(tauri::generate_context!())
        .expect("ошибка запуска приложения")
        .run(|app, ev| {
            if let tauri::RunEvent::ExitRequested { api, code, .. } = ev {
                // Закрытие последнего окна не завершает программу (живём в трее),
                // явный выход идёт через quit() с кодом.
                if code.is_none() {
                    api.prevent_exit();
                }
            }
            let _ = app;
        });
}
