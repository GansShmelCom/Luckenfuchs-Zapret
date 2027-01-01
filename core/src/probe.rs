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
    /// Должны открыться все адреса имени (до трёх), а не любой из них: программа сама
    /// выбирает адрес, и удачный ответ с соседнего ей не поможет.
    #[serde(default)]
    pub every: bool,
}

impl Target {
    fn new(id: &str, group: Group, host: &str, path: &str, min_bytes: usize, weight: u32) -> Self {
        Target { id: id.into(), group, host: host.into(), path: path.into(), min_bytes, weight, ws: false, capture: false, every: false }
    }
}

/// Цели проверки. `sites` — всё, что входит в группу «Сайты» (включённые сервисы и свои
/// сайты), `custom` — только свои: первые три тоже участвуют в подборе.
pub fn targets_with(sites: &[String], custom: &[String]) -> Vec<Target> {
    let mut v = default_targets();
    v.retain(|t| t.group != Group::Other || crate::lists::covers(sites, &t.host));
    let known: Vec<String> = v.iter().map(|t| t.host.clone()).collect();
    for d in custom.iter().filter(|d| !known.contains(d)).take(3) {
        v.push(Target::new(&format!("my-{d}"), Group::Other, d, "/", 32 * 1024, 1));
    }
    v
}

pub fn default_targets() -> Vec<Target> {
    use Group::*;
    let mut v = vec![
        Target::new("yt-main", Youtube, "www.youtube.com", "/", 64 * 1024, 3),
        Target::new("yt-img", Youtube, "i.ytimg.com", "/vi/dQw4w9WgXcQ/hqdefault.jpg", 20 * 1024, 2),
        Target::new("yt-video", Youtube, "redirector.googlevideo.com", "/report_mapping?di=no", 1, 2),
        Target::new("dc-main", Discord, "discord.com", "/", 48 * 1024, 3),
        // То, что открывает сама программа Discord: обновление, загрузки и страница /app.
        Target::new("dc-app", Discord, "discord.com", "/app", 32 * 1024, 3),
        Target::new("dc-updates", Discord, "updates.discord.com", "/", 1, 3),
        Target::new("dc-dl", Discord, "stable.dl2.discordapp.net", "/", 1, 1),
        Target::new("dc-gateway", Discord, "gateway.discord.gg", "/", 1, 2),
        Target::new("dc-cdn", Discord, "cdn.discordapp.com", "/", 1, 1),
        Target::new("dc-media", Discord, "media.discordapp.net", "/", 1, 1),
        Target::new("tg-site", Telegram, "telegram.org", "/", 24 * 1024, 2),
        Target::new("tg-web", Telegram, "web.telegram.org", "/k/", 1, 1),
        Target::new("tg-ws2", Telegram, "kws2.web.telegram.org", "/apiws", 1, 3),
        Target::new("tg-ws4", Telegram, "kws4.web.telegram.org", "/apiws", 1, 1),
        Target::new("other-rt", Other, "rutracker.org", "/forum/index.php", 32 * 1024, 1),
        // Несколько сайтов: если один закрыт по IP, остальные всё равно подбираются.
        Target::new("other-x", Other, "x.com", "/", 32 * 1024, 1),
        Target::new("other-ig", Other, "www.instagram.com", "/", 32 * 1024, 1),
        Target::new("other-wa", Other, "web.whatsapp.com", "/", 32 * 1024, 1),
    ];
    for t in v.iter_mut() {
        t.ws = t.host.starts_with("kws");
        t.capture = t.id == "yt-video";
        t.every = matches!(t.id.as_str(), "dc-app" | "dc-updates" | "dc-gateway");
    }
    v
}

/// Настоящий видеосервер YouTube. redirector.googlevideo.com/report_mapping отвечает
/// понятным именем кластера («1.2.3.4 => rostelecom-bka5 (…)»), а в адресе сервера оно
/// записано простым шифром замены: rostelecom-bka5 → sn-gvnuxaxjvh-c356.
pub fn youtube_node_target(body: &str) -> Option<Target> {
    const PLAIN: &[u8] = b"uzpkfa50vqlgb61wrmhc72xsnid83ytoje94-";
    const CODED: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz-";
    let word = body.split("=>").nth(1)?.split_whitespace().next()?;
    let name = if word.starts_with("sn-") {
        word.to_string()
    } else {
        let mut n = String::from("sn-");
        for b in word.bytes() {
            n.push(CODED[PLAIN.iter().position(|p| *p == b)?] as char);
        }
        n
    };
    if name.len() < 6 || name.len() > 40 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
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
    let mut tail: Vec<u8> = Vec::new();
    let mut end: Option<End> = None;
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
        if end.is_none() {
            head.extend_from_slice(&buf[..n]);
            res.status = parse_status(&head);
            end = response_end(&head);
        }
        tail.extend_from_slice(&buf[..n]);
        tail.drain(..tail.len().saturating_sub(5));
        if t.capture && body.len() < 4096 {
            body.extend_from_slice(&buf[..n.min(4096 - body.len())]);
        }
        // Короткий ответ пришёл целиком, хотя сервер не закрыл соединение: это успех, а не зависание.
        let whole = match end {
            Some(End::At(k)) => res.bytes >= k,
            Some(End::Chunked) => tail == b"0\r\n\r\n",
            _ => false,
        };
        if res.status.is_some() && (whole || res.bytes >= min_bytes || (t.ws && res.status == Some(101))) {
            finish(res, &body);
            return Ok(());
        }
    }
}

/// Где заканчивается ответ.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    /// Столько байт вместе с заголовками.
    At(usize),
    Chunked,
    /// До закрытия соединения.
    Close,
}

/// None, пока заголовки не пришли целиком.
fn response_end(head: &[u8]) -> Option<End> {
    let h = match head.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(p) => p + 4,
        None => return (head.len() > 32 * 1024).then_some(End::Close),
    };
    if matches!(parse_status(head), Some(204 | 304)) {
        return Some(End::At(h));
    }
    let text = String::from_utf8_lossy(&head[..h]).to_ascii_lowercase();
    let field = |n: &str| text.lines().find_map(|l| l.strip_prefix(n)).map(|v| v.trim().to_string());
    if field("transfer-encoding:").is_some_and(|v| v.contains("chunked")) {
        return Some(End::Chunked);
    }
    Some(field("content-length:").and_then(|v| v.parse::<usize>().ok()).map_or(End::Close, |n| End::At(h + n)))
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

/// Разрешение имени через DNS-over-HTTPS: спрашиваем сразу несколько серверов и берём
/// первый непустой ответ (часть из них у провайдера бывает закрыта). Если не ответил
/// никто — системный DNS. Только IPv4.
pub async fn resolve(host: &str) -> Vec<IpAddr> {
    use futures::stream::{FuturesUnordered, StreamExt};
    let mut all: FuturesUnordered<_> = [("1.1.1.1", "/dns-query"), ("8.8.8.8", "/resolve"), ("1.0.0.1", "/dns-query"), ("8.8.4.4", "/resolve")]
        .into_iter()
        .map(|(ip, path)| doh(ip, path, host))
        .collect();
    while let Some(r) = all.next().await {
        if let Ok(v) = r {
            if !v.is_empty() {
                return v;
            }
        }
    }
    system_resolve(host).await
}

/// Серверы шифрованного DNS, на которые программа умеет переключать Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsProvider {
    pub id: &'static str,
    pub title: &'static str,
    pub host: &'static str,
    pub v4: [&'static str; 2],
    pub v6: [&'static str; 2],
}

pub const DNS_PROVIDERS: [DnsProvider; 2] = [
    DnsProvider { id: "cloudflare", title: "Cloudflare", host: "cloudflare-dns.com", v4: ["1.1.1.1", "1.0.0.1"], v6: ["2606:4700:4700::1111", "2606:4700:4700::1001"] },
    DnsProvider { id: "google", title: "Google", host: "dns.google", v4: ["8.8.8.8", "8.8.4.4"], v6: ["2001:4860:4860::8888", "2001:4860:4860::8844"] },
];

/// Первый сервер, до которого из этой сети проходит именно шифрованный DNS. Windows
/// обращается к нему по имени, поэтому проверяем с тем же именем в TLS.
pub async fn working_dns() -> Option<DnsProvider> {
    for p in DNS_PROVIDERS {
        let t = Target::new("dns", Group::Other, p.host, "/", 1, 1);
        for ip in p.v4 {
            if probe_ip(&t, ip.parse().unwrap(), Timeouts::default()).await.ok {
                return Some(p);
            }
        }
    }
    None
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

/// Что происходит с сайтом, простыми словами.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteVerdict {
    Opens,
    /// Открывается, но сам сайт отвечает отказом (403, 451): часто так закрываются от России.
    Refuses,
    /// Блокировка по имени: обход может помочь.
    Blocked,
    /// Нет соединения с адресом: нужен VPN или сайт не работает.
    ByIp,
    NotFound,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteCheck {
    pub host: String,
    pub verdict: SiteVerdict,
    /// Системный DNS выдаёт неверный адрес.
    pub dns_spoofed: bool,
    pub detail: String,
}

pub fn site_verdict(r: &ProbeResult) -> SiteVerdict {
    match (r.ok, r.status, r.kind) {
        (true, Some(403 | 451), _) => SiteVerdict::Refuses,
        (true, ..) => SiteVerdict::Opens,
        (_, _, FailKind::Dns) => SiteVerdict::NotFound,
        (_, _, FailKind::Tcp) => SiteVerdict::ByIp,
        _ => SiteVerdict::Blocked,
    }
}

/// Хост из заголовка Location, если ответ — перенаправление.
fn redirect(r: &ProbeResult) -> Option<(String, String)> {
    if !matches!(r.status, Some(301 | 302 | 303 | 307 | 308)) {
        return None;
    }
    let head = r.body.as_deref()?.split("\r\n\r\n").next()?;
    let line = head.lines().find(|l| l.to_ascii_lowercase().starts_with("location:"))?;
    let url = line[9..].trim();
    let rest = url.strip_prefix("https://")?;
    let host = crate::lists::normalize(rest)?;
    let path = rest.find('/').map_or("/", |p| &rest[p..]);
    path.bytes().all(|b| b.is_ascii_graphic()).then(|| (host, path.to_string()))
}

/// Проверить сайт с этого компьютера, как он открывается прямо сейчас.
pub async fn check_site(host: &str) -> SiteCheck {
    let dns = dns_check(host).await;
    let (mut h, mut path, mut ips) = (host.to_string(), "/".to_string(), dns.secure);
    let mut last = None;
    for _ in 0..3 {
        let mut t = Target::new("site", Group::Other, &h, &path, 64 * 1024, 1);
        t.capture = true;
        let mut r = ProbeResult::failed(&t, FailKind::Dns, "адрес не найден");
        for ip in ips.iter().take(2) {
            r = probe_ip(&t, *ip, Timeouts::default()).await;
            if r.kind != FailKind::Tcp {
                break;
            }
        }
        let next = redirect(&r);
        last = Some(r);
        let Some((nh, np)) = next else { break };
        if nh != h {
            ips = resolve(&nh).await;
        }
        (h, path) = (nh, np);
    }
    let r = last.expect("хотя бы одна проверка была");
    SiteCheck {
        host: host.into(),
        verdict: site_verdict(&r),
        dns_spoofed: dns.suspicious,
        detail: r.error.unwrap_or_else(|| format!("ответ {}", r.status.unwrap_or(0))),
    }
}

/// Скачать небольшой текстовый файл по HTTPS. None — не вышло.
pub async fn https_text(host: &str, path: &str) -> Option<String> {
    let mut t = Target::new("text", Group::Other, host, path, 64 * 1024, 1);
    t.capture = true;
    let ip = *resolve(host).await.first()?;
    let r = probe_ip(&t, ip, Timeouts::default()).await;
    let body = r.body.filter(|_| r.ok && r.status == Some(200))?;
    body.split_once("\r\n\r\n").map(|(_, b)| b.to_string())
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

    #[test]
    fn end_of_response() {
        assert_eq!(response_end(b"HTTP/1.1 200 OK\r\nContent-"), None);
        assert_eq!(response_end(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab"), Some(End::At(43)));
        assert_eq!(response_end(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n"), Some(End::Chunked));
        assert_eq!(response_end(b"HTTP/1.1 204 No Content\r\n\r\n"), Some(End::At(27)));
        assert_eq!(response_end(b"HTTP/1.1 200 OK\r\n\r\n"), Some(End::Close));
    }

    #[test]
    fn site_verdicts_and_redirects() {
        let t = &default_targets()[0];
        let f = |k| site_verdict(&ProbeResult::failed(t, k, ""));
        assert_eq!(f(FailKind::Tcp), SiteVerdict::ByIp);
        assert_eq!(f(FailKind::Stall), SiteVerdict::Blocked);
        let mut r = ProbeResult { ok: true, status: Some(301), body: Some("HTTP/1.1 301 M\r\nLocation: https://www.a.ru/x?y\r\n\r\n".into()), ..ProbeResult::failed(t, FailKind::None, "") };
        assert_eq!(redirect(&r), Some(("www.a.ru".into(), "/x?y".into())));
        r.status = Some(451);
        assert_eq!((redirect(&r), site_verdict(&r)), (None, SiteVerdict::Refuses));
    }

    #[test]
    fn custom_domains_become_targets() {
        let c: Vec<String> = ["x.com", "a.ru", "b.ru", "c.ru", "d.ru"].map(String::from).to_vec();
        let t = targets_with(&c, &c);
        assert!(t.iter().any(|t| t.id == "other-x") && !t.iter().any(|t| t.id == "other-rt"), "выключенный сервис не проверяется");
        assert_eq!(t.iter().filter(|t| t.id.starts_with("my-")).count(), 3);
        assert!(!t.iter().any(|t| t.id == "my-x.com"));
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
            let len = if behaviour == "short" { 2 } else { 100_000 };
            let _ = t.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n").as_bytes()).await;
            match behaviour {
                "full" => { let _ = t.write_all(&vec![b'x'; 100_000]).await; let _ = t.shutdown().await; }
                "short" => { let _ = t.write_all(b"ok").await; let _ = t.flush().await; tokio::time::sleep(Duration::from_secs(10)).await; }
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
    async fn short_answer_without_close_is_ok() {
        let (a, c) = tls_server("short").await;
        let to = Timeouts { stall: Duration::from_millis(800), ..Timeouts::default() };
        let r = probe_ip_cfg(&t(64 * 1024), a, to, c).await;
        assert!(r.ok, "{r:?}");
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
        assert!(t.iter().all(|x| crate::lists::SERVICES.iter().any(|s| s.group == x.group && s.domains.iter().any(|d| x.host.ends_with(d)))), "каждая цель должна попадать в список своей группы");
        let node = youtube_node_target("62.0.0.0/16 => sn-4g5e6nze (moscow)\n").unwrap();
        assert_eq!(node.host, "rr1---sn-4g5e6nze.googlevideo.com");
        // Живой пример: так этот кластер «Ростелекома» называется в адресах видео.
        let node = youtube_node_target("1.2.3.4 => rostelecom-bka5 (1.2.3.0/24)\n").unwrap();
        assert_eq!(node.host, "rr1---sn-gvnuxaxjvh-c356.googlevideo.com");
        assert!(youtube_node_target("x => Плохое (имя)").is_none());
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
