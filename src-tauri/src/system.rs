//! Настройки, установка файлов движка и автозапуск.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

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

pub fn hostlist_path() -> PathBuf {
    data_dir().join("hostlist.txt")
}

fn settings_path() -> PathBuf {
    data_dir().join("settings.json")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Выбранная стратегия (id из каталога).
    pub strategy: Option<String>,
    /// Включать обход при запуске программы.
    pub enabled: bool,
    pub autostart: bool,
    pub quic: bool,
    pub discord_voice: bool,
    /// Дополнительные домены пользователя.
    pub custom_domains: Vec<String>,
    /// Последний отчёт автоподбора (для экрана «результаты»).
    pub last_report: Option<zcore::autodetect::Report>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            strategy: None,
            enabled: false,
            autostart: false,
            quic: true,
            discord_voice: true,
            custom_domains: vec![],
            last_report: None,
        }
    }
}

impl Settings {
    pub fn load() -> Self {
        fs::read_to_string(settings_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
        let tmp = settings_path().with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        fs::rename(&tmp, settings_path()).map_err(|e| e.to_string())
    }

    pub fn write_hostlist(&self) -> Result<(), String> {
        fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
        fs::write(hostlist_path(), zcore::lists::compose(&self.custom_domains)).map_err(|e| e.to_string())
    }
}

/// Копирует файлы движка из ресурсов установщика в ProgramData.
/// Файл копируется, если его нет или отличается размер (обновление программы).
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
            let same = matches!((fs::metadata(&from), fs::metadata(&to)), (Ok(a), Ok(b)) if a.len() == b.len());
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
  <RegistrationInfo><Description>ShmelPK Zapret: обход блокировок при входе в Windows</Description></RegistrationInfo>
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
