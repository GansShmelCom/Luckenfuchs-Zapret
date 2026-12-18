//! Проверка доступности: свой маленький HTTPS-клиент поверх rustls.
//!
//! Почему не reqwest: нужен полный контроль над таймаутами по шагам
//! (соединение / TLS / «зависание» на середине ответа), а ClientHello должен
//! быть похож на браузерный. rustls с провайдером aws-lc-rs по умолчанию
//! отправляет постквантовую долю ключа X25519MLKEM768, как Chrome и Edge, и
//! ClientHello занимает больше одного пакета. Стратегия, прошедшая такую
//! проверку, с большей вероятностью сработает и в браузере.

use crate::lists::Group;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use rustls::pki_types::ServerName;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    pub id: String,
    /// Группа сервиса: для каждой группы подбирается своя стратегия.
    pub group: Group,
    pub host: String,
    pub path: String,
    /// Сколько байт ответа нужно получить, чтобы засчитать успех,
    /// если сервер не закрыл соединение раньше. Больше 16 КБ, чтобы поймать
    /// типичное «зависание» ТСПУ после первых ~16 КБ.
    pub min_bytes: usize,
    /// Вес в итоговой оценке.
    pub weight: u32,
    /// Запрос WebSocket (Upgrade), как у Telegram Web: сервер отвечает 101.
    #[serde(default)]
    pub ws: bool,
    /// Сохранить начало тела ответа (нужно, чтобы узнать видеосервер YouTube).
    #[serde(default)]
    pub capture: bool,
}

impl Target {
    fn new(id: &str, group: Group, host: &str, path: &str, min_bytes: usize, weight: u32) -> Self {
        Target { id: id.into(), group, host: host.into(), path: path.into(), min_bytes, weight, ws: false, capture: false }
    }
}

pub fn default_targets() -> Vec<Target> {
    use Group::*;
    let mut v = vec![
        Target::new("yt-main", Youtube, "www.youtube.com", "/", 64 * 1024, 3),
        Target::new("yt-img", Youtube, "i.ytimg.com", "/vi/dQw4w9WgXcQ/hqdefault.jpg", 20 * 1024, 2),
        Target::new("yt-video", Youtube, "redirector.googlevideo.com", "/report_mapping?di=no", 1, 2),
        Target::new("dc-main", Discord, "discord.com", "/", 48 * 1024, 3),
        Target::new("dc-gateway", Discord, "gateway.discord.gg", "/", 1, 2),
        Target::new("dc-cdn", Discord, "cdn.discordapp.com", "/", 1, 1),
        Target::new("dc-media", Discord, "media.discordapp.net", "/", 1, 1),
        Target::new("tg-site", Telegram, "telegram.org", "/", 24 * 1024, 2),
        Target::new("tg-web", Telegram, "web.telegram.org", "/k/", 1, 1),
        Target::new("tg-ws2", Telegram, "kws2.web.telegram.org", "/apiws", 1, 3),
        Target::new("tg-ws4", Telegram, "kws4.web.telegram.org", "/apiws", 1, 1),
        Target::new("other-rt", Other, "rutracker.org", "/forum/index.php", 32 * 1024, 1),
    ];
    for t in v.iter_mut() {
        t.ws = t.host.starts_with("kws");
        t.capture = t.id == "yt-video";
    }
    v
}

/// Настоящий видеосервер YouTube. Имя узла (sn-xxxx) берётся из ответа
/// redirector.googlevideo.com/report_mapping — у каждого провайдера свой.
pub fn youtube_node_target(body: &str) -> Option<Target> {
    let i = body.find("sn-")?;
    let name: String = body[i..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    if name.len() < 6 || name.len() > 40 {
        return None;
    }
    let host = format!("rr1---{name}.googlevideo.com");
    Some(Target::new("yt-node", Group::Youtube, &host, "/generate_204", 1, 3))
}

/// Тип неудачи: по нему видно, как именно блокирует провайдер.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailKind {
    #[default]
    None,
    /// Адрес не нашёлся.
    Dns,
    /// TCP-соединение не устанавливается: блокировка по IP, обход DPI не поможет.
    Tcp,
    /// Соединение сброшено (RST) — типичная блокировка по SNI.
    Reset,
    /// ClientHello ушёл, ответа нет — «чёрная дыра» по SNI.
    TlsTimeout,
    /// Данные пошли и остановились (обычно после ~16 КБ).
    Stall,
    /// Ошибка TLS (подмена сертификата провайдером и т.п.).
    Tls,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub target: String,
    pub group: Group,
    pub ok: bool,
    pub ms: u64,
    pub bytes: usize,
    pub status: Option<u16>,
    pub error: Option<String>,
    #[serde(default)]
    pub kind: FailKind,
    /// Начало тела ответа для целей с capture. В отчёт не сохраняется.
    #[serde(skip)]
    pub body: Option<String>,
}

impl ProbeResult {
    pub fn failed(t: &Target, kind: FailKind, error: &str) -> Self {
        ProbeResult {
            target: t.id.clone(), group: t.group, ok: false, ms: 0, bytes: 0, status: None,
            error: Some(error.into()), kind, body: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    pub connect: Duration,
    pub handshake: Duration,
    /// Максимальная пауза между порциями данных.
    pub stall: Duration,
    pub total: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(3),
            handshake: Duration::from_millis(3500),
            stall: Duration::from_secs(3),
            total: Duration::from_secs(8),
        }
    }
}

pub(crate) fn tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        cfg.resumption = rustls::client::Resumption::disabled();
        Arc::new(cfg)
    })
    .clone()
}

/// Одна HTTPS-проверка: TCP → TLS с SNI = host → GET → чтение ответа.
pub async fn probe_ip(target: &Target, ip: IpAddr, to: Timeouts) -> ProbeResult {
    probe_ip_cfg(target, SocketAddr::new(ip, 443), to, tls_config()).await
}

pub(crate) async fn probe_ip_cfg(target: &Target, addr: SocketAddr, to: Timeouts, cfg: Arc<rustls::ClientConfig>) -> ProbeResult {
    let started = Instant::now();
    let mut res = ProbeResult {
        target: target.id.clone(), group: target.group,
        ok: false, ms: 0, bytes: 0, status: None, error: None, kind: FailKind::None, body: None,
    };
    let outcome = timeout(to.total, run_request(target, addr, to, cfg, &mut res)).await;
    match outcome {
        Ok(Ok(())) => res.ok = true,
        Ok(Err((kind, e))) => {
            res.kind = kind;
            res.error = Some(e);
        }
        Err(_) => {
            res.kind = if res.bytes > 0 { FailKind::Stall } else { FailKind::TlsTimeout };
            res.error = Some(format!("общий таймаут, получено {} байт", res.bytes));
        }
    }
    res.ms = started.elapsed().as_millis() as u64;
    res
}

type Fail = (FailKind, String);

fn io_fail(stage: &str, e: &std::io::Error, default: FailKind) -> Fail {
    use std::io::ErrorKind::*;
    let kind = match e.kind() {
        ConnectionReset | ConnectionAborted => FailKind::Reset,
        UnexpectedEof => FailKind::Reset,
        _ => default,
    };
    (kind, format!("{stage}: {}", io_kind(e)))
}

fn ws_key() -> String {
    // Ключ WebSocket — 16 случайных байт в base64. Проверять ответ сервера по
    // нему не нужно: нам важен только сам ответ 101.
    let mut b = [0u8; 16];
    getrandom_fill(&mut b);
    crate::util::base64(&b)
}

pub(crate) fn getrandom_fill(buf: &mut [u8]) {
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(buf);
}

async fn run_request(t: &Target, addr: SocketAddr, to: Timeouts, cfg: Arc<rustls::ClientConfig>, res: &mut ProbeResult) -> Result<(), Fail> {
    let (host, path, min_bytes) = (&t.host, &t.path, t.min_bytes);
    let tcp = match timeout(to.connect, TcpStream::connect(addr)).await {
        Err(_) => return Err((FailKind::Tcp, "таймаут TCP-соединения (похоже на блокировку по IP)".into())),
        Ok(Err(e)) => return Err((FailKind::Tcp, format!("TCP: {}", io_kind(&e)))),
        Ok(Ok(s)) => s,
    };
    let _ = tcp.set_nodelay(true);
    let name = ServerName::try_from(host.to_string()).map_err(|_| (FailKind::Other, "некорректное имя хоста".to_string()))?;
    let mut tls = match timeout(to.handshake, TlsConnector::from(cfg).connect(name, tcp)).await {
        Err(_) => return Err((FailKind::TlsTimeout, "таймаут TLS (ClientHello не прошёл)".into())),
        Ok(Err(e)) => return Err(io_fail("TLS", &e, FailKind::Tls)),
        Ok(Ok(s)) => s,
    };
    let extra = if t.ws {
        format!("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n", ws_key())
    } else {
        "Accept-Encoding: identity\r\nConnection: close\r\n".to_string()
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36\r\nAccept: */*\r\n{extra}\r\n"
    );
    tls.write_all(req.as_bytes()).await.map_err(|e| io_fail("отправка запроса", &e, FailKind::Other))?;

    let mut buf = vec![0u8; 16 * 1024];
    let mut head: Vec<u8> = Vec::new();
    let mut body: Vec<u8> = Vec::new();
    let finish = |res: &mut ProbeResult, body: &[u8]| {
        if t.capture && !body.is_empty() {
            res.body = Some(String::from_utf8_lossy(body).into_owned());
        }
    };
    loop {
        let n = match timeout(to.stall, tls.read(&mut buf)).await {
            Err(_) => {
                if res.bytes == 0 {
                    return Err((FailKind::TlsTimeout, "нет ответа на запрос".into()));
                }
                return Err((FailKind::Stall, format!("ответ завис после {} байт", res.bytes)));
            }
            Ok(Err(e)) => {
                // Некоторые серверы закрывают TLS без close_notify — это нормальный конец.
                if e.kind() == std::io::ErrorKind::UnexpectedEof && res.status.is_some() {
                    finish(res, &body);
                    return Ok(());
                }
                let default = if res.bytes > 0 { FailKind::Stall } else { FailKind::Other };
                return Err(io_fail(&format!("чтение после {} байт", res.bytes), &e, default));
            }
            Ok(Ok(n)) => n,
        };
        if n == 0 {
            finish(res, &body);
            return if res.status.is_some() { Ok(()) } else { Err((FailKind::Reset, "соединение закрыто без ответа".into())) };
        }
        res.bytes += n;
        if res.status.is_none() {
            head.extend_from_slice(&buf[..n.min(64)]);
            res.status = parse_status(&head);
        }
        if t.capture && body.len() < 4096 {
            body.extend_from_slice(&buf[..n.min(4096 - body.len())]);
        }
        if res.status.is_some() && (res.bytes >= min_bytes || (t.ws && res.status == Some(101))) {
            finish(res, &body);
            return Ok(());
        }
    }
}

fn parse_status(head: &[u8]) -> Option<u16> {
    let s = std::str::from_utf8(head).ok()?;
    let line = s.lines().next()?;
    let mut it = line.split_whitespace();
    if !it.next()?.starts_with("HTTP/") {
        return None;
    }
    it.next()?.parse().ok()
}

fn io_kind(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionReset => "соединение сброшено (RST)".into(),
        ConnectionAborted => "соединение прервано".into(),
        ConnectionRefused => "соединение отклонено".into(),
        TimedOut => "таймаут".into(),
        UnexpectedEof => "соединение оборвалось".into(),
        _ => e.to_string(),
    }
}

// ---------------- DNS ----------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsCheck {
    pub host: String,
    pub system: Vec<IpAddr>,
    pub secure: Vec<IpAddr>,
    /// Системный DNS провайдера, похоже, подменяет или прячет адрес.
    pub suspicious: bool,
}

/// Разрешение имени через DNS-over-HTTPS (Cloudflare, затем Google),
/// при неудаче — через системный DNS. Только IPv4.
pub async fn resolve(host: &str) -> Vec<IpAddr> {
    for (ip, path) in [("1.1.1.1", "/dns-query"), ("8.8.8.8", "/resolve")] {
        if let Ok(v) = doh(ip, path, host).await {
            if !v.is_empty() {
                return v;
            }
        }
    }
    system_resolve(host).await
}

pub async fn system_resolve(host: &str) -> Vec<IpAddr> {
    match timeout(Duration::from_secs(4), tokio::net::lookup_host((host, 443))).await {
        Ok(Ok(it)) => {
            let mut v: Vec<IpAddr> = it.map(|a| a.ip()).filter(|i| i.is_ipv4()).collect();
            v.dedup();
            v
        }
        _ => Vec::new(),
    }
}

pub async fn dns_check(host: &str) -> DnsCheck {
    let (system, secure) = tokio::join!(system_resolve(host), resolve(host));
    let bogus = |i: &IpAddr| match i {
        IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_unspecified() || v.is_link_local()
            || v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]),
        IpAddr::V6(v) => v.is_loopback() || v.is_unspecified(),
    };
    let mut suspicious = !secure.is_empty() && (system.is_empty() || system.iter().any(bogus));
    // Провайдер может отдавать адрес своей заглушки, который выглядит обычным.
    // Если адреса не совпадают, а до системного не достучаться, — это подмена.
    if !suspicious && !secure.is_empty() && !system.iter().any(|i| secure.contains(i)) {
        let reach = |ip: IpAddr| async move {
            matches!(timeout(Duration::from_secs(3), TcpStream::connect(SocketAddr::new(ip, 443))).await, Ok(Ok(_)))
        };
        let (sys_ok, sec_ok) = tokio::join!(reach(system[0]), reach(secure[0]));
        suspicious = !sys_ok && sec_ok;
    }
    DnsCheck { host: host.into(), system, secure, suspicious }
}

async fn doh(server: &str, path: &str, host: &str) -> Result<Vec<IpAddr>, String> {
    let ip: IpAddr = server.parse().map_err(|_| "ip")?;
    let fut = async {
        let tcp = TcpStream::connect(SocketAddr::new(ip, 443)).await.map_err(|e| e.to_string())?;
        let name = ServerName::IpAddress(ip.into());
        let mut tls = TlsConnector::from(tls_config()).connect(name, tcp).await.map_err(|e| e.to_string())?;
        let req = format!("GET {path}?name={host}&type=A HTTP/1.1\r\nHost: {server}\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n");
        tls.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        let _ = tls.read_to_end(&mut body).await; // EOF без close_notify допустим
        Ok::<Vec<u8>, String>(body)
    };
    let raw = timeout(Duration::from_secs(5), fut).await.map_err(|_| "таймаут DoH".to_string())??;
    let text = String::from_utf8_lossy(&raw);
    let json_start = text.find('{').ok_or("нет JSON")?;
    let json_end = text.rfind('}').ok_or("нет JSON")?;
    let v: serde_json::Value = serde_json::from_str(&text[json_start..=json_end]).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    if let Some(ans) = v.get("Answer").and_then(|a| a.as_array()) {
        for a in ans {
            if a.get("type").and_then(|t| t.as_u64()) == Some(1) {
                if let Some(ip) = a.get("data").and_then(|d| d.as_str()).and_then(|d| d.parse().ok()) {
                    out.push(ip);
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn status_parse() {
        assert_eq!(parse_status(b"HTTP/1.1 404 Not Found\r\n"), Some(404));
        assert_eq!(parse_status(b"garbage"), None);
    }
    async fn tls_server(behaviour: &'static str) -> (SocketAddr, Arc<rustls::ClientConfig>) {
        use tokio::net::TcpListener;
        let ck = rcgen::generate_simple_self_signed(vec!["test.local".into()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::try_from(ck.key_pair.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let scfg = rustls::ServerConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().unwrap()
            .with_no_client_auth().with_single_cert(vec![cert.clone()], key).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut t = acceptor.accept(s).await.unwrap();
            let mut b = [0u8; 2048];
            let _ = t.read(&mut b).await;
            let _ = t.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n").await;
            match behaviour {
                "full" => { let _ = t.write_all(&vec![b'x'; 100_000]).await; let _ = t.shutdown().await; }
                "stall" => { let _ = t.write_all(&vec![b'x'; 16_000]).await; let _ = t.flush().await; tokio::time::sleep(Duration::from_secs(10)).await; }
                _ => {}
            }
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let ccfg = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap()
            .with_root_certificates(roots).with_no_client_auth();
        (addr, Arc::new(ccfg))
    }

    fn t(min: usize) -> Target {
        Target::new("t", Group::Other, "test.local", "/", min, 1)
    }

    #[tokio::test]
    async fn probe_full_ok() {
        let (a, c) = tls_server("full").await;
        let r = probe_ip_cfg(&t(64 * 1024), a, Timeouts::default(), c).await;
        assert!(r.ok, "{:?}", r);
        assert_eq!(r.status, Some(200));
    }

    #[tokio::test]
    async fn probe_detects_16k_stall() {
        let (a, c) = tls_server("stall").await;
        let to = Timeouts { stall: Duration::from_millis(800), ..Timeouts::default() };
        let r = probe_ip_cfg(&t(64 * 1024), a, to, c).await;
        assert!(!r.ok);
        assert!(r.error.as_deref().unwrap_or("").contains("завис"), "{:?}", r);
    }

    #[tokio::test]
    async fn probe_small_target_ok_on_stall_after_min() {
        let (a, c) = tls_server("stall").await;
        let to = Timeouts { stall: Duration::from_millis(800), ..Timeouts::default() };
        let r = probe_ip_cfg(&t(1), a, to, c).await;
        assert!(r.ok, "{:?}", r);
    }

    #[test]
    fn targets_ok() {
        let t = default_targets();
        for g in Group::ALL {
            assert!(t.iter().any(|x| x.group == g), "нет целей для {g:?}");
        }
        assert!(t.iter().all(|x| crate::lists::group_contains(x.group, &x.host)), "каждая цель должна попадать в список своей группы");
        let node = youtube_node_target("62.0.0.0/16 => sn-4g5e6nze (moscow)\n").unwrap();
        assert_eq!(node.host, "rr1---sn-4g5e6nze.googlevideo.com");
        assert!(crate::lists::group_contains(Group::Youtube, &node.host));
        assert!(youtube_node_target("nothing").is_none());
    }
}

#[cfg(test)]
mod kx_tests {
    #[test]
    fn client_hello_is_post_quantum_like_browsers() {
        let p = rustls::crypto::aws_lc_rs::default_provider();
        let names: Vec<String> = p.kx_groups.iter().map(|g| format!("{:?}", g.name())).collect();
        assert_eq!(names.first().map(|s| s.as_str()), Some("X25519MLKEM768"), "{names:?}");
    }
}
