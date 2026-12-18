#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;
mod system;

use engine::WinwsEngine;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use system::Settings;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tokio::sync::Mutex;
use zcore::args::{build_args, BuildOptions, EnginePaths};
use zcore::autodetect::{Detector, Engine, Progress};
use zcore::catalog::Catalog;
use zcore::probe::default_targets;

struct AppState {
    engine: Mutex<WinwsEngine>,
    /// Журнал winws2 отдельно от движка: во время подбора движок занят.
    log: Arc<std::sync::Mutex<std::collections::VecDeque<String>>>,
    settings: Mutex<Settings>,
    catalog: Catalog,
    paths: EnginePaths,
    /// Ошибка установки файлов движка, если была.
    setup_error: Option<String>,
    detecting: AtomicBool,
    cancel: Arc<AtomicBool>,
}

#[derive(Serialize, Clone)]
struct StrategyInfo {
    id: String,
    name: String,
}

#[derive(Serialize, Clone)]
struct StateView {
    running: bool,
    detecting: bool,
    strategy: Option<StrategyInfo>,
    settings: Settings,
    strategies: Vec<StrategyInfo>,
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
    let settings = st.settings.lock().await.clone();
    let strategy = settings
        .strategy
        .as_ref()
        .and_then(|id| st.catalog.get(id))
        .map(|s| StrategyInfo { id: s.id.clone(), name: s.name.clone() });
    StateView {
        running,
        detecting: st.detecting.load(Ordering::Relaxed),
        strategy,
        settings,
        strategies: st.catalog.strategies.iter().map(|s| StrategyInfo { id: s.id.clone(), name: s.name.clone() }).collect(),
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

/// Запустить обход с выбранной стратегией из настроек.
async fn start_engine(app: &AppHandle) -> Result<(), String> {
    let st = app.state::<AppState>();
    if let Some(e) = &st.setup_error {
        return Err(e.clone());
    }
    let settings = st.settings.lock().await.clone();
    let id = settings.strategy.clone().ok_or("Сначала подберите стратегию: кнопка «Подобрать автоматически».")?;
    let strategy = st.catalog.get(&id).ok_or("Сохранённая стратегия не найдена в каталоге. Запустите подбор заново.")?.clone();
    settings.write_hostlist()?;
    let args = build_args(&st.paths, &strategy, &opts(&settings));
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

#[tauri::command]
async fn get_state(app: AppHandle, st: State<'_, AppState>) -> Result<StateView, String> {
    Ok(view(&app, &st).await)
}

#[tauri::command]
async fn enable(app: AppHandle, st: State<'_, AppState>) -> Result<(), String> {
    if st.detecting.load(Ordering::SeqCst) {
        return Err("Дождитесь окончания подбора.".into());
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
        return Err("Идёт подбор стратегии. Дождитесь окончания или нажмите «Отменить».".into());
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

#[tauri::command]
async fn select_strategy(app: AppHandle, st: State<'_, AppState>, id: String) -> Result<(), String> {
    if st.detecting.load(Ordering::SeqCst) {
        return Err("Идёт подбор стратегии. Дождитесь окончания или нажмите «Отменить».".into());
    }
    if st.catalog.get(&id).is_none() {
        return Err("нет такой стратегии".into());
    }
    let was_running = st.engine.lock().await.is_running();
    {
        let mut s = st.settings.lock().await;
        s.strategy = Some(id);
        s.save()?;
    }
    let r = if was_running { start_engine(&app).await } else { Ok(()) };
    notify(&app).await;
    r
}

#[tauri::command]
async fn save_settings(app: AppHandle, st: State<'_, AppState>, autostart: bool, quic: bool, discord_voice: bool, custom_domains: String) -> Result<Vec<String>, String> {
    if st.detecting.load(Ordering::SeqCst) {
        return Err("Идёт подбор стратегии. Дождитесь окончания или нажмите «Отменить».".into());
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
        s.custom_domains = domains;
        s.save()?;
        s.write_hostlist()?;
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
        start_engine(&app).await?; // перезапуск с новым списком и опциями
    }
    notify(&app).await;
    Ok(rejected)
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
    settings.write_hostlist()?;
    notify(&app).await;

    let app2 = app.clone();
    tauri::async_runtime::spawn(async move {
        let st = app2.state::<AppState>();
        let detector = Detector {
            catalog: &st.catalog,
            targets: default_targets(),
            paths: st.paths.clone(),
            opts: opts(&settings),
            timeouts: Default::default(),
            cancel: st.cancel.clone(),
        };
        let report = {
            let mut eng = st.engine.lock().await;
            let emitter = app2.clone();
            detector.run(&mut *eng, move |p: Progress| { let _ = emitter.emit("autodetect", &p); }).await
        };
        {
            let mut s = st.settings.lock().await;
            if let Some(best) = &report.best {
                s.strategy = Some(best.clone());
            }
            s.last_report = Some(report.clone());
            let _ = s.save();
        }
        st.detecting.store(false, Ordering::SeqCst);
        // Найдена стратегия — сразу включаем обход.
        if report.best.is_some() && !report.cancelled {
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
            let settings = Settings::load();
            let _ = settings.write_hostlist();
            let paths = EnginePaths { dir: system::engine_dir(), hostlist: system::hostlist_path() };
            let engine = WinwsEngine::new(paths.exe());
            if let Some(e) = &setup_error {
                engine.push_log(e.clone());
            }
            let enabled_on_launch = settings.enabled;
            let log = engine.log.clone();
            app.manage(AppState {
                engine: Mutex::new(engine),
                log,
                settings: Mutex::new(settings),
                catalog: Catalog::embedded(),
                paths,
                setup_error,
                detecting: AtomicBool::new(false),
                cancel: Arc::new(AtomicBool::new(false)),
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

            if enabled_on_launch || autostart {
                tauri::async_runtime::spawn(async move {
                    if let Err(e) = start_engine(&handle).await {
                        let _ = handle.emit("error", e);
                    }
                    notify(&handle).await;
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_state, enable, disable, select_strategy, save_settings,
            autodetect, cancel_autodetect, stop_foreign, get_log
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
