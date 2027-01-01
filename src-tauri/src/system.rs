//! Настройки, установка файлов движка и автозапуск.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use zcore::autodetect::Report;
use zcore::catalog::Strategy;
use zcore::lists::{covers, Group, Service, SERVICES};
use zcore::probe::DnsProvider;
use zcore::tgproxy::Route;

/// Рабочая папка в C:\ProgramData: путь без пробелов и кириллицы.
/// cygwin-сборка winws2 и драйвер WinDivert надёжнее работают с ASCII-путями,
/// а в профиле пользователя имя может быть русским.
pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("C:\\ProgramData"));
    base.join("ShmelPK").join("zapret")
}

pub fn engine_dir() -> PathBuf {
    data_dir().join("engine")
}

pub fn lists_dir() -> PathBuf {
    data_dir().join("lists")
}

fn settings_path() -> PathBuf {
    data_dir().join("settings.json")
}

fn report_path() -> PathBuf {
    data_dir().join("report.json")
}

fn default_true() -> bool {
    true
}

/// Что делать с обходом, пока запущена программа.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GameMode {
    /// Не трогать голосовой трафик: сайты и чат Discord работают.
    Gentle,
    /// Остановить обход полностью.
    Off,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Game {
    /// Имя файла программы, например cs2.exe.
    pub exe: String,
    pub mode: GameMode,
}

/// Помощь зависающим видео YouTube (режим YouTube WS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VideoMode {
    /// Включать, если подобранная стратегия не открыла видеосервер.
    #[default]
    Auto,
    On,
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Подобранная стратегия для каждой группы. Нет записи — обход группе не нужен
    /// или не нашёлся.
    pub strategies: BTreeMap<Group, Strategy>,
    /// Ключи стратегий, с которыми по словам пользователя не открывается.
    pub rejected: BTreeMap<Group, Vec<String>>,
    /// Включать обход при запуске программы.
    pub enabled: bool,
    pub autostart: bool,
    pub quic: bool,
    pub discord_voice: bool,
    /// Фоновая проверка и переподбор отвалившейся группы.
    #[serde(default = "default_true")]
    pub self_heal: bool,
    /// Локальный прокси для Telegram Desktop.
    pub telegram_proxy: bool,
    /// Секрет прокси (hex, 16 байт). Создаётся один раз, чтобы ссылка не менялась.
    pub tg_secret: String,
    pub tg_port: u16,
    pub tg_route: Route,
    /// Свой домен на Cloudflare для запасного маршрута Telegram (пусто — встроенные).
    pub tg_cf_domain: String,
    pub video_mode: VideoMode,
    /// Дополнительные домены пользователя (группа «Сайты»).
    pub custom_domains: Vec<String>,
    /// Сайты, которые обход не трогает никогда.
    pub exclude: Vec<String>,
    /// Сервисы, которые пользователь включил или выключил сам.
    pub services: BTreeMap<String, bool>,
    /// Программы, на время работы которых обход ослабляется или останавливается.
    pub games: Vec<Game>,
    pub auto_update: bool,
    /// Прежние настройки DNS сетевых адаптеров (JSON от PowerShell).
    /// Есть значение — защищённый DNS включён программой.
    pub dns_backup: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            strategies: BTreeMap::new(),
            rejected: BTreeMap::new(),
            enabled: false,
            autostart: false,
            quic: true,
            discord_voice: true,
            self_heal: true,
            telegram_proxy: false,
            tg_secret: String::new(),
            tg_port: zcore::tgproxy::DEFAULT_PORT,
            tg_route: Route::Auto,
            tg_cf_domain: String::new(),
            video_mode: VideoMode::Auto,
            custom_domains: vec![],
            exclude: vec![],
            services: BTreeMap::new(),
            games: vec![],
            auto_update: true,
            dns_backup: None,
        }
    }
}

impl Settings {
    pub fn load() -> Self {
        let mut s: Settings = fs::read_to_string(settings_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        // Стратегии из файла попадают в командную строку: проверяем, как каталог с сервера.
        s.strategies.retain(|_, st| st.validate().is_ok());
        if s.tg_port == 0 {
            s.tg_port = zcore::tgproxy::DEFAULT_PORT;
        }
        s
    }

    pub fn save(&self) -> Result<(), String> {
        write_atomic(&settings_path(), &serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?)
    }

    pub fn write_lists(&self) -> Result<(), String> {
        fs::create_dir_all(lists_dir()).map_err(|e| e.to_string())?;
        for g in Group::ALL {
            let list = match g {
                Group::Other => self.sites(),
                // Сети Cloudflare тоже замедляют: запасному маршруту Telegram нужен обход.
                Group::Telegram => {
                    let cf = if self.tg_route != Route::Direct { zcore::tgproxy::cf_domains(&self.tg_cf_domain) } else { vec![] };
                    let web = if self.on(g) { g.domains() } else { &[] };
                    web.iter().map(|d| d.to_string()).chain(cf).collect()
                }
                _ if !self.on(g) => vec![],
                _ => g.domains().iter().map(|d| d.to_string()).collect(),
            };
            fs::write(lists_dir().join(g.list_file()), zcore::lists::compose(list.iter().map(String::as_str))).map_err(|e| e.to_string())?;
        }
        fs::write(lists_dir().join("exclude.txt"), zcore::lists::compose(self.exclude.iter().map(String::as_str))).map_err(|e| e.to_string())
    }

    pub fn service_on(&self, s: &Service) -> bool {
        self.services.get(s.id).copied().unwrap_or(s.default_on)
    }

    /// Включена ли группа. «Сайты» включены, пока в них есть хоть один домен.
    pub fn on(&self, g: Group) -> bool {
        match g {
            Group::Other => !self.sites().is_empty(),
            _ => SERVICES.iter().filter(|s| s.group == g).any(|s| self.service_on(s)),
        }
    }

    /// Домены группы «Сайты»: включённые сервисы и сайты пользователя.
    pub fn sites(&self) -> Vec<String> {
        let on = SERVICES.iter().filter(|s| s.group == Group::Other && self.service_on(s));
        on.flat_map(|s| s.domains).map(|d| d.to_string()).chain(self.custom_domains.iter().cloned()).collect()
    }

    /// Все домены, к которым сейчас применяется обход.
    pub fn covered(&self, host: &str) -> bool {
        let fixed = [Group::Youtube, Group::Discord, Group::Telegram].into_iter().filter(|g| self.on(*g));
        let all: Vec<String> = fixed.flat_map(|g| g.domains()).map(|d| d.to_string()).chain(self.sites()).collect();
        covers(&all, host) && !covers(&self.exclude, host)
    }

    /// Секрет Telegram-прокси; создаётся при первом обращении.
    pub fn tg_secret(&mut self) -> [u8; 16] {
        if let Some(v) = zcore::util::unhex(&self.tg_secret).filter(|v| v.len() == 16) {
            let mut a = [0u8; 16];
            a.copy_from_slice(&v);
            return a;
        }
        let s = zcore::tgproxy::new_secret();
        self.tg_secret = zcore::util::hex(&s);
        s
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

pub fn load_report() -> Option<Report> {
    fs::read_to_string(report_path()).ok().and_then(|s| serde_json::from_str(&s).ok())
}

pub fn save_report(r: &Report) -> Result<(), String> {
    write_atomic(&report_path(), &serde_json::to_vec(r).map_err(|e| e.to_string())?)
}

/// Копирует файлы движка из ресурсов установщика в ProgramData.
/// Файл копируется, если его нет или он отличается (обновление программы).
pub fn install_engine(resources: &Path) -> Result<(), String> {
    let src = resources.join("zapret");
    if !src.join("winws2.exe").exists() {
        return Err(format!("в установке нет файлов движка: {}", src.display()));
    }
    copy_tree(&src, &engine_dir())
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            copy_tree(&from, &to)?;
        } else {
            // По содержимому: у новой версии скрипта размер может совпасть со старым.
            let same = matches!((fs::read(&from), fs::read(&to)), (Ok(a), Ok(b)) if a == b);
            if !same {
                // Если файл занят (winws2 от прошлой сессии ещё работает) — оставляем старый.
                if let Err(e) = fs::copy(&from, &to) {
                    if !to.exists() {
                        return Err(format!("{}: {e}", to.display()));
                    }
                }
            }
        }
    }
    Ok(())
}

// ---------------- автозапуск ----------------

const TASK_NAME: &str = "ShmelPK Zapret";

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Задача планировщика при входе в Windows с наивысшими правами:
/// так программа стартует без окна UAC. Через XML, потому что у задач,
/// созданных простым schtasks, есть лимит работы 72 часа и запрет на батарее.
pub fn set_autostart(enable: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const NO_WINDOW: u32 = 0x0800_0000;
        if !enable {
            let _ = std::process::Command::new("schtasks")
                .args(["/Delete", "/TN", TASK_NAME, "/F"])
                .creation_flags(NO_WINDOW)
                .output();
            return Ok(());
        }
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let user = format!(
            "{}\\{}",
            std::env::var("USERDOMAIN").unwrap_or_default(),
            std::env::var("USERNAME").unwrap_or_default()
        );
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Lückenfuchs: обход блокировок при входе в Windows</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId><Delay>PT10S</Delay></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>{cmd}</Command><Arguments>--autostart</Arguments></Exec></Actions>
</Task>
"#,
            user = xml_escape(&user),
            cmd = xml_escape(&exe.to_string_lossy())
        );
        // schtasks надёжно читает XML в UTF-16 LE с BOM.
        let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
        for u in xml.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let file = data_dir().join("autostart-task.xml");
        fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
        fs::write(&file, bytes).map_err(|e| e.to_string())?;
        let out = std::process::Command::new("schtasks")
            .args(["/Create", "/TN", TASK_NAME, "/XML"])
            .arg(&file)
            .arg("/F")
            .creation_flags(NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        let _ = fs::remove_file(&file);
        if !out.status.success() {
            return Err(format!("планировщик заданий: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (enable, TASK_NAME, xml_escape(""));
        Err("автозапуск доступен только в Windows".into())
    }
}

// ---------------- метки времени TCP ----------------

/// Разрешить Windows метки времени TCP. Часть стратегий (fooling «timestamp») портит метку
/// в поддельном пакете; без этой настройки меток нет и такие стратегии не действуют.
pub fn enable_tcp_timestamps() -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new("netsh")
            .args(["interface", "tcp", "set", "global", "timestamps=enabled"])
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("netsh: {}", out.status));
        }
    }
    Ok(())
}

// ---------------- защищённый DNS ----------------

#[cfg(windows)]
fn powershell(script: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const NO_WINDOW: u32 = 0x0800_0000;
    let file = data_dir().join("dns.ps1");
    fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
    // UTF-8 с BOM: иначе Windows PowerShell 5 читает скрипт в кодировке ANSI.
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(script.as_bytes());
    fs::write(&file, bytes).map_err(|e| e.to_string())?;
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&file)
        .creation_flags(NO_WINDOW)
        .output()
        .map_err(|e| format!("PowerShell: {e}"))?;
    let _ = fs::remove_file(&file);
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("PowerShell: {}", if err.is_empty() { stdout } else { err }));
    }
    Ok(stdout)
}

/// Скрипт: запомнить DNS физических адаптеров, поставить выбранный сервер и
/// разрешить Windows 11 шифровать запросы (DoH). Адаптеры VPN не трогаем.
/// __V4__, __V6__ и __HOST__ подставляются из zcore::probe::DNS_PROVIDERS.
#[cfg(windows)]
const DNS_ENABLE_PS: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$state = @()
$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface })
if ($adapters.Count -eq 0) { throw 'нет подключённых сетевых адаптеров' }
foreach ($a in $adapters) {
  $g = $a.InterfaceGuid
  $v4 = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$g" -ErrorAction SilentlyContinue).NameServer
  $v6 = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$g" -ErrorAction SilentlyContinue).NameServer
  $state += [pscustomobject]@{ index = $a.ifIndex; v4 = "$v4"; v6 = "$v6" }
}
$doh = $true
foreach ($ip in __V4__,__V6__) {
  & netsh dns add encryption server=$ip dohtemplate=https://__HOST__/dns-query autoupgrade=yes udpfallback=no 2>&1 | Out-Null
  & netsh dns set encryption server=$ip dohtemplate=https://__HOST__/dns-query autoupgrade=yes udpfallback=no 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) { $doh = $false }
}
foreach ($a in $adapters) {
  try { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses (__V4__,__V6__) }
  catch { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses (__V4__) }
}
Clear-DnsClientCache
[pscustomobject]@{ adapters = $state; doh = $doh; provider = '__ID__' } | ConvertTo-Json -Compress -Depth 4
"#;

#[cfg(windows)]
const DNS_RESTORE_PS: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$s = Get-Content -Raw -Encoding UTF8 -Path $env:SHMELPK_DNS_BACKUP | ConvertFrom-Json
foreach ($x in @($s.adapters)) {
  $list = @()
  foreach ($v in @($x.v4, $x.v6)) { if ($v) { $list += ($v -split '[ ,]' | Where-Object { $_ }) } }
  try {
    if ($list.Count -gt 0) { Set-DnsClientServerAddress -InterfaceIndex $x.index -ServerAddresses $list }
    else { Set-DnsClientServerAddress -InterfaceIndex $x.index -ResetServerAddresses }
  } catch { }
}
Clear-DnsClientCache
'ok'
"#;

/// Включить защищённый DNS. Возвращает (резервная копия прежних настроек, шифрование включено).
pub fn dns_enable(p: DnsProvider) -> Result<(String, bool), String> {
    #[cfg(windows)]
    {
        let list = |a: &[&str]| a.iter().map(|x| format!("'{x}'")).collect::<Vec<_>>().join(",");
        let script = DNS_ENABLE_PS
            .replace("__V4__", &list(&p.v4))
            .replace("__V6__", &list(&p.v6))
            .replace("__HOST__", p.host)
            .replace("__ID__", p.id);
        let out = powershell(&script)?;
        let json = out.lines().last().unwrap_or("").to_string();
        let v: serde_json::Value = serde_json::from_str(&json).map_err(|_| format!("неожиданный ответ PowerShell: {out}"))?;
        Ok((json, v.get("doh").and_then(|d| d.as_bool()).unwrap_or(false)))
    }
    #[cfg(not(windows))]
    {
        let _ = p;
        Err("доступно только в Windows".into())
    }
}

/// Название сервера из резервной копии. В копиях версии 0.2 его нет: там был только Cloudflare.
pub fn dns_provider_title(backup: &str) -> &'static str {
    let id = serde_json::from_str::<serde_json::Value>(backup).ok().and_then(|v| v["provider"].as_str().map(String::from));
    zcore::probe::DNS_PROVIDERS.iter().find(|p| Some(p.id) == id.as_deref()).unwrap_or(&zcore::probe::DNS_PROVIDERS[0]).title
}

/// Вернуть DNS адаптеров, как было до включения.
pub fn dns_restore(backup: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        let file = data_dir().join("dns-backup.json");
        fs::write(&file, backup).map_err(|e| e.to_string())?;
        std::env::set_var("SHMELPK_DNS_BACKUP", &file);
        let r = powershell(DNS_RESTORE_PS).map(|_| ());
        let _ = fs::remove_file(&file);
        r
    }
    #[cfg(not(windows))]
    {
        let _ = backup;
        Err("доступно только в Windows".into())
    }
}

/// Открыть ссылку (tg://, https://) программой по умолчанию.
/// Через url.dll, а не cmd: в ссылке есть «&», который cmd понял бы как команду.
pub fn open_url(url: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = url;
        Err("доступно только в Windows".into())
    }
}
