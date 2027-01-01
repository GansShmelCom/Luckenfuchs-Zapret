//! Какие программы сейчас запущены: для списка «Игры».

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AppWindow {
    pub exe: String,
    pub title: String,
}

/// "C:\\Games\\CS2.exe" -> "CS2.exe". None, если это не имя программы.
pub fn exe_name(raw: &str) -> Option<String> {
    let n = raw.trim().trim_matches('"').rsplit(['\\', '/']).next()?.trim().to_string();
    let bad = |c: char| c.is_control() || "<>:|?*\"".contains(c);
    (n.len() > 4 && n.len() < 200 && n.to_lowercase().ends_with(".exe") && !n.contains(bad)).then_some(n)
}

/// Имена всех запущенных программ: (pid, имя файла).
#[cfg(windows)]
pub fn running() -> Vec<(u32, String)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    let mut out = Vec::new();
    // SAFETY: снимок проверяется на ошибку и закрывается, dwSize задан, как требует API.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut e);
        while ok != 0 {
            let n = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len());
            out.push((e.th32ProcessID, String::from_utf16_lossy(&e.szExeFile[..n])));
            ok = Process32NextW(snap, &mut e);
        }
        CloseHandle(snap);
    }
    out
}

#[cfg(not(windows))]
pub fn running() -> Vec<(u32, String)> {
    Vec::new()
}

/// Программы с видимым окном, кроме самой Windows и нашей.
#[cfg(windows)]
pub fn windows() -> Vec<AppWindow> {
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible};
    unsafe extern "system" fn each(h: HWND, l: LPARAM) -> i32 {
        let out = &mut *(l as *mut Vec<(u32, String)>);
        let mut buf = [0u16; 160];
        let n = GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32);
        if IsWindowVisible(h) != 0 && n > 0 {
            let mut pid = 0;
            GetWindowThreadProcessId(h, &mut pid);
            out.push((pid, String::from_utf16_lossy(&buf[..n as usize])));
        }
        1
    }
    let mut found: Vec<(u32, String)> = Vec::new();
    // SAFETY: EnumWindows вызывает each синхронно, указатель на found жив всё это время.
    unsafe { EnumWindows(Some(each), &mut found as *mut _ as LPARAM) };
    const SYSTEM: [&str; 6] = ["explorer.exe", "textinputhost.exe", "applicationframehost.exe", "systemsettings.exe", "shellexperiencehost.exe", "searchhost.exe"];
    let procs = running();
    let me = std::process::id();
    let mut out: Vec<AppWindow> = Vec::new();
    for (pid, title) in found {
        let Some((_, exe)) = procs.iter().find(|(p, _)| *p == pid) else { continue };
        let low = exe.to_lowercase();
        if pid != me && !SYSTEM.contains(&low.as_str()) && !out.iter().any(|w| w.exe.to_lowercase() == low) {
            out.push(AppWindow { exe: exe.clone(), title });
        }
    }
    out.sort_by_key(|w| w.title.to_lowercase());
    out
}

#[cfg(not(windows))]
pub fn windows() -> Vec<AppWindow> {
    Vec::new()
}
