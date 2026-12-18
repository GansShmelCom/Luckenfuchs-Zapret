#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;
mod system;

use engine::WinwsEngine;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use system::Settings;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tokio::sync::Mutex;
use zcore::args::{build_args, BuildOptions, EnginePaths};
use zcore::autodetect::{Detector, Engine, GroupReport, GroupStatus, Progress, Report};
use zcore::catalog::{Catalog, Strategy};
use zcore::lists::Group;
use zcore::probe::{default_targets, Timeouts};
use zcore::tgproxy::TgProxy;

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
}

impl AppState {
    fn log(&self, line: impl Into<String>) {
        engine::push(&self.log, line.into());
    }
}

#[derive(Serialize, Clone)]
struct GroupView {
    id: Group,
    title: &'static str,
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
}

#[derive(Serialize, Clone)]
struct StateView {
    running: bool,
    detecting: bool,
    groups: Vec<GroupView>,
    settings: Settings,
    tg: TgView,
    dns_spoofed: bool,
    dns_secure: bool,
    has_report: bool,
    catalog_updated: String,
    setup_error: Option<String>,
    version: String,
}

fn opts(s: &Settings) -> BuildOptions {
    BuildOptions { quic: s.quic, discord_voice: s.discord_voice, testing: false }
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
                strategy: cur.map(|s| s.name.clone()),
                strategy_id: cur.map(|s| s.id.clone()),
                status: gr.map(|r| r.status),
                score: tried.map(|o| o.min_score.min(o.score)).or(gr.map(|r| r.best_score)).unwrap_or(0),
                max_score: tried.map(|o| o.max_score).or(gr.map(|r| r.max_score)).unwrap_or(0),
            }
        })
        .collect();
    let tg_running = st.tg.lock().await.is_some();
    let link = zcore::tgproxy::link(settings.tg_port, &settings.tg_secret());
    StateView {
        running,
        detecting: st.detecting.load(Ordering::Relaxed),
        groups,
        tg: TgView { running: tg_running, enabled: settings.telegram_proxy, link, port: settings.tg_port },
        dns_spoofed: report.as_ref().map(|r| r.dns_spoofed).unwrap_or(false),
        dns_secure: settings.dns_backup.is_some(),
        has_report: report.is_some(),
        settings,
        catalog_updated: st.catalog.updated.clone(),
        setup_error: st.setup_error.clone(),
        version: app.package_info().version.to_string(),
    }
}

async fn notify(app: &AppHandle) {
    let st = app.state::<AppState>();
    let v = view(app, &st).await;
    update_tray(app, v.running);
    let _ = app.emit("state", v);
}

fn profiles(s: &Settings) -> Vec<(Group, &Strategy)> {
    s.strategies.iter().map(|(g, st)| (*g, st)).collect()
}

/// Запустить обход со стратегиями из настроек.
async fn start_engine(app: &AppHandle) -> Result<(), String> {
    let st = app.state::<AppState>();
    if let Some(e) = &st.setup_error {
        return Err(e.clone());
    }
    let settings = st.settings.lock().await.clone();
    if settings.strategies.is_empty() {
        return Err("Сначала подберите стратегии: кнопка «Подобрать автоматически».".into());
    }
    settings.write_lists()?;
    let args = build_args(&st.paths, &profiles(&settings), &opts(&settings));
    let mut eng = st.engine.lock().await;
    let own = eng.pid();
    let foreign = engine::foreign_instances(own);
    if !foreign.is_empty() {
        return Err(foreign_msg(&foreign));
    }
    eng.start(args).await
}

fn foreign_msg(f: &[(String, u32)]) -> String {
    let list: Vec<String> = f.iter().map(|(n, p)| format!("{n} (PID {p})")).collect();
    format!("Уже запущена другая программа обхода: {}. Закройте её или нажмите «Остановить чужие».", list.join(", "))
}

const BUSY: &str = "Идёт подбор стратегии. Дождитесь окончания или нажмите «Отменить».";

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

#[tauri::command]
async fn save_settings(
    app: AppHandle,
    st: State<'_, AppState>,
    autostart: bool,
    quic: bool,
    discord_voice: bool,
    self_heal: bool,
    custom_domains: String,
) -> Result<Vec<String>, String> {
    if st.detecting.load(Ordering::SeqCst) {
        return Err(BUSY.into());
    }
    let mut rejected = Vec::new();
    let mut domains = Vec::new();
    for line in custom_domains.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match zcore::lists::normalize(line) {
            Some(d) if !domains.contains(&d) => domains.push(d),
            Some(_) => {}
            None => rejected.push(line.to_string()),
        }
    }
    let autostart_changed;
    {
        let mut s = st.settings.lock().await;
        autostart_changed = s.autostart != autostart;
        s.autostart = autostart;
        s.quic = quic;
        s.discord_voice = discord_voice;
        s.self_heal = self_heal;
        s.custom_domains = domains;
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
    if st.engine.lock().await.is_running() {
        start_engine(&app).await?; // перезапуск с новыми списками и опциями
    }
    notify(&app).await;
    Ok(rejected)
}

fn detector<'a>(st: &'a AppState, settings: &Settings, groups: Vec<Group>, budget: Duration) -> Detector<'a> {
    let fixed = settings.strategies.iter().filter(|(g, _)| !groups.contains(g)).map(|(g, s)| (*g, s.clone())).collect();
    Detector {
        catalog: &st.catalog,
        targets: default_targets(),
        paths: st.paths.clone(),
        opts: opts(settings),
        timeouts: Timeouts::default(),
        cancel: st.cancel.clone(),
        budget,
        groups,
        fixed,
    }
}

/// Записать итог подбора групп в настройки: лучшая стратегия — в работу,
/// «не нужен», «недоступно» и «не нашлось» — профиль группы убирается.
async fn apply_report(st: &AppState, groups: &[GroupReport]) {
    let mut s = st.settings.lock().await;
    for gr in groups {
        let Some(g) = gr.group else { continue };
        match (&gr.best, gr.status) {
            (Some(best), GroupStatus::Found | GroupStatus::Partial) => {
                s.strategies.insert(g, best.clone());
            }
            (_, GroupStatus::NotNeeded | GroupStatus::Unreachable | GroupStatus::Failed) => {
                s.strategies.remove(&g);
            }
            _ => {}
        }
    }
    let _ = s.save();
}

#[tauri::command]
async fn autodetect(app: AppHandle, st: State<'_, AppState>) -> Result<(), String> {
    if let Some(e) = &st.setup_error {
        return Err(e.clone());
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
        let det = detector(&st, &settings, Group::ALL.to_vec(), DETECT_BUDGET);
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
                apply_report(&st, &report.groups).await;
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
            if let Err(e) = r {
                let _ = app2.emit("error", e);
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
    let (port, secret) = {
        let mut s = st.settings.lock().await;
        let secret = s.tg_secret();
        let _ = s.save();
        (s.tg_port, secret)
    };
    let log = st.log.clone();
    let p = TgProxy::start(port, secret, Arc::new(move |l: String| engine::push(&log, l))).await?;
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
        let (backup, doh) = tauri::async_runtime::spawn_blocking(system::dns_enable).await.map_err(|e| e.to_string())??;
        let mut s = st.settings.lock().await;
        s.dns_backup = Some(backup);
        s.save()?;
        st.log(format!("> DNS сетевых адаптеров: 1.1.1.1 (Cloudflare){}", if doh { ", шифрование DoH" } else { "" }));
        if doh {
            "Включён DNS Cloudflare 1.1.1.1 с шифрованием (DoH).".to_string()
        } else {
            "Включён DNS Cloudflare 1.1.1.1. Эта версия Windows не умеет шифровать DNS — если сайты всё ещё не открываются, включите «Безопасный DNS» в настройках браузера.".to_string()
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
    let groups: Vec<Group> = settings.strategies.keys().copied().collect();
    if groups.is_empty() {
        return vec![];
    }
    let expected: Vec<(Group, u32, u32)> = {
        let rep = st.report.lock().await;
        groups
            .iter()
            .filter_map(|g| {
                let gr = rep.as_ref()?.group(*g)?;
                let cur = settings.strategies.get(g)?;
                let o = gr.tried.iter().find(|o| o.strategy.key() == cur.key())?;
                Some((*g, o.min_score.min(o.score), o.max_score))
            })
            .collect()
    };
    let det = detector(st, settings, groups, HEAL_BUDGET);
    let now = det.check().await;
    // Всё по нулям — скорее всего пропал интернет, а не сломался обход.
    if now.iter().all(|(_, sc, _)| *sc == 0) {
        return vec![];
    }
    now.into_iter()
        .filter(|(g, sc, max)| {
            expected.iter().any(|(eg, esc, emax)| eg == g && *emax > 0 && *max > 0 && sc * emax < esc * max)
        })
        .map(|(g, ..)| g)
        .collect()
}

async fn heal_once(app: &AppHandle) -> Result<(), String> {
    let st = app.state::<AppState>();
    let settings = st.settings.lock().await.clone();
    if !settings.self_heal || st.detecting.load(Ordering::SeqCst) || !st.engine.lock().await.is_running() {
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
        apply_report(&st, &report.groups).await;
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
        "Переподбор закончен, но полностью рабочая стратегия нашлась не для всех. Если сайты не открываются, запустите полный подбор или включите VPN ShmelPK.".to_string()
    };
    st.log(format!("> самовосстановление: {msg}"));
    let _ = app.emit("heal", msg);
    notify(app).await;
    r
}

// ---------------- трей ----------------

fn update_tray(app: &AppHandle, running: bool) {
    if let Some(tray) = app.tray_by_id("main") {
        let _ = tray.set_tooltip(Some(if running { "ShmelPK Zapret — обход включён" } else { "ShmelPK Zapret — выключен" }));
    }
    if let Some(item) = app.try_state::<TrayToggle>() {
        let _ = item.0.set_text(if running { "Выключить обход" } else { "Включить обход" });
    }
}

struct TrayToggle(MenuItem<tauri::Wry>);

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
            });

            // Трей
            let toggle = MenuItem::with_id(app, "toggle", "Включить обход", true, None::<&str>)?;
            let open = MenuItem::with_id(app, "open", "Открыть", true, None::<&str>)?;
            let exit = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &toggle, &exit])?;
            app.manage(TrayToggle(toggle));
            let mut tray = TrayIconBuilder::with_id("main")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("ShmelPK Zapret")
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
            tauri::async_runtime::spawn(heal_loop(handle));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_state, get_report, enable, disable, select_strategy, save_settings,
            autodetect, cancel_autodetect, stop_foreign, get_log, tg_set, tg_connect, dns_secure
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
