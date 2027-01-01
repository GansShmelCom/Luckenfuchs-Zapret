//! Процесс winws2: запуск, остановка, журнал вывода.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const LOG_LINES: usize = 600;
/// Сколько максимум ждать строки «capture is started» после запуска.
/// При первом запуске WinDivert ставит драйвер, это бывает небыстро.
const READY_TIMEOUT: Duration = Duration::from_secs(6);
const READY_MARK: &str = "capture is started";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct WinwsEngine {
    exe: PathBuf,
    child: Option<Child>,
    pub log: Arc<Mutex<VecDeque<String>>>,
    ready: Arc<AtomicBool>,
}

impl WinwsEngine {
    pub fn new(exe: PathBuf) -> Self {
        Self { exe, child: None, log: Arc::new(Mutex::new(VecDeque::new())), ready: Arc::new(AtomicBool::new(false)) }
    }

    pub fn is_running(&mut self) -> bool {
        match self.child.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(|c| c.id())
    }

    pub fn push_log(&self, line: impl Into<String>) {
        push(&self.log, line.into());
    }

    fn tail(&self, n: usize) -> String {
        let l = self.log.lock().unwrap();
        l.iter().rev().take(n).rev().cloned().collect::<Vec<_>>().join("\n")
    }
}

pub fn push(log: &Arc<Mutex<VecDeque<String>>>, line: String) {
    let mut l = log.lock().unwrap();
    if l.len() >= LOG_LINES {
        l.pop_front();
    }
    l.push_back(line);
}

impl zcore::autodetect::Engine for WinwsEngine {
    async fn start(&mut self, args: Vec<String>) -> Result<(), String> {
        self.stop().await;
        if !self.exe.exists() {
            return Err(format!("не найден {}", self.exe.display()));
        }
        let mut cmd = Command::new(&self.exe);
        cmd.args(&args)
            .current_dir(self.exe.parent().unwrap_or(std::path::Path::new(".")))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        self.ready.store(false, Ordering::SeqCst);
        let mut child = cmd.spawn().map_err(|e| format!("не удалось запустить winws2: {e}"))?;
        push(&self.log, format!("> winws2 {}", args.join(" ")));
        for stream in [child.stdout.take().map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>),
                       child.stderr.take().map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>)]
            .into_iter()
            .flatten()
        {
            let log = self.log.clone();
            let ready = self.ready.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stream).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    if l.contains(READY_MARK) {
                        ready.store(true, Ordering::SeqCst);
                    }
                    push(&log, l);
                }
            });
        }
        self.child = Some(child);

        // Ждём, пока WinDivert начнёт перехват, или пока процесс не упадёт.
        let started = std::time::Instant::now();
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if let Some(c) = self.child.as_mut() {
                if let Ok(Some(status)) = c.try_wait() {
                    self.child = None;
                    tokio::time::sleep(Duration::from_millis(100)).await; // дочитать вывод
                    return Err(format!("winws2 сразу завершился ({status}). Последние строки:\n{}", self.tail(8)));
                }
            }
            if self.ready.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(150)).await;
                return Ok(());
            }
            if started.elapsed() > READY_TIMEOUT {
                // Старые сборки могут не писать строку готовности — считаем запущенным.
                return Ok(());
            }
        }
    }

    async fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(3), c.wait()).await;
            push(&self.log, "> winws2 остановлен".into());
        }
    }
}

/// Другие экземпляры winws/winws2 (другие программы обхода) мешают:
/// два перехватчика WinDivert на одном трафике ломают стратегии.
pub fn foreign_instances(own_pid: Option<u32>) -> Vec<(String, u32)> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut found = Vec::new();
        for image in ["winws.exe", "winws2.exe", "goodbyedpi.exe"] {
            let out = std::process::Command::new("tasklist")
                .args(["/FI", &format!("IMAGENAME eq {image}"), "/FO", "CSV", "/NH"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            if let Ok(o) = out {
                for line in String::from_utf8_lossy(&o.stdout).lines() {
                    let cols: Vec<&str> = line.split("\",\"").map(|c| c.trim_matches('"')).collect();
                    if cols.len() > 1 && cols[0].eq_ignore_ascii_case(image) {
                        if let Ok(pid) = cols[1].parse::<u32>() {
                            if Some(pid) != own_pid {
                                found.push((image.to_string(), pid));
                            }
                        }
                    }
                }
            }
        }
        found
    }
    #[cfg(not(windows))]
    {
        let _ = own_pid;
        Vec::new()
    }
}

pub fn kill_pids(pids: &[u32]) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        for pid in pids {
            let _ = std::process::Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }
    #[cfg(not(windows))]
    let _ = pids;
}
