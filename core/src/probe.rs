//! Проверка доступности: свой маленький HTTPS-клиент поверх rustls.
//!
//! Почему не reqwest: нужен полный контроль над таймаутами по шагам
//! (соединение / TLS / «зависание» на середине ответа), а ClientHello должен
//! быть похож на браузерный. rustls с провайдером aws-lc-rs по умолчанию
//! отправляет постквантовую долю ключа X25519MLKEM768, как Chrome и Edge, и
//! ClientHello занимает больше одного пакета. Стратегия, прошедшая такую
//! проверку, с большей вероятностью сработает и в браузере.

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
    /// Группа для интерфейса и итоговой оценки: youtube / discord / other.
    pub group: String,
    pub host: String,
    pub path: String,
    /// Сколько байт ответа нужно получить, чтобы засчитать успех,
    /// если сервер не закрыл соединение раньше. Больше 16 КБ, чтобы поймать
    /// типичное «зависание» ТСПУ после первых ~16 КБ.
    pub min_bytes: usize,
    /// Вес в итоговой оценке.
    pub weight: u32,
}

pub fn default_targets() -> Vec<Target> {
    let t = |id: &str, group: &str, host: &str, path: &str, min_bytes: usize, weight: u32| Target {
        id: id.into(), group: group.into(), host: host.into(), path: path.into(), min_bytes, weight,
    };
    vec![
        t("yt-main", "youtube", "www.youtube.com", "/", 64 * 1024, 3),
        t("yt-img", "youtube", "i.ytimg.com", "/vi/dQw4w9WgXcQ/hqdefault.jpg", 20 * 1024, 2),
        t("yt-video", "youtube", "redirector.googlevideo.com", "/report_mapping", 1, 3),
        t("dc-main", "discord", "discord.com", "/", 32 * 1024, 3),
        t("dc-gateway", "discord", "gateway.discord.gg", "/", 1, 2),
        t("dc-cdn", "discord", "cdn.discordapp.com", "/", 1, 1),
        t("other-rt", "other", "rutracker.org", "/forum/index.php", 32 * 1024, 1),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub target: String,
    pub group: String,
    pub ok: bool,
    pub ms: u64,
    pub bytes: usize,
    pub status: Option<u16>,
    pub error: Option<String>,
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
            connect: Duration::from_secs(4),
            handshake: Duration::from_secs(4),
            stall: Duration::from_secs(4),
            total: Duration::from_secs(9),
        }
    }
}

fn tls_config() -> Arc<rustls::ClientConfig> {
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
        target: target.id.clone(), group: target.group.clone(),
        ok: false, ms: 0, bytes: 0, status: None, error: None,
    };
    let outcome = timeout(to.total, run_request(&target.host, &target.path, addr, target.min_bytes, to, cfg, &mut res)).await;
    match outcome {
        Ok(Ok(())) => res.ok = true,
        Ok(Err(e)) => res.error = Some(e),
        Err(_) => res.error = Some(format!("общий таймаут, получено {} байт", res.bytes)),
    }
    res.ms = started.elapsed().as_millis() as u64;
    res
}

async fn run_request(host: &str, path: &str, addr: SocketAddr, min_bytes: usize, to: Timeouts, cfg: Arc<rustls::ClientConfig>, res: &mut ProbeResult) -> Result<(), String> {
    let tcp = match timeout(to.connect, TcpStream::connect(addr)).await {
        Err(_) => return Err("таймаут TCP-соединения".into()),
        Ok(Err(e)) => return Err(format!("TCP: {}", io_kind(&e))),
        Ok(Ok(s)) => s,
    };
    let _ = tcp.set_nodelay(true);
    let name = ServerName::try_from(host.to_string()).map_err(|_| "некорректное имя хоста".to_string())?;
    let mut tls = match timeout(to.handshake, TlsConnector::from(cfg).connect(name, tcp)).await {
        Err(_) => return Err("таймаут TLS (ClientHello не прошёл)".into()),
        Ok(Err(e)) => return Err(format!("TLS: {}", io_kind(&e))),
        Ok(Ok(s)) => s,
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await.map_err(|e| format!("отправка запроса: {}", io_kind(&e)))?;

    let mut buf = vec![0u8; 16 * 1024];
    let mut head: Vec<u8> = Vec::new();
    loop {
        let n = match timeout(to.stall, tls.read(&mut buf)).await {
            Err(_) => return Err(format!("ответ завис после {} байт", res.bytes)),
            Ok(Err(e)) => {
                // Некоторые серверы закрывают TLS без close_notify — это нормальный конец.
                if e.kind() == std::io::ErrorKind::UnexpectedEof && res.status.is_some() {
                    return Ok(());
                }
                return Err(format!("чтение после {} байт: {}", res.bytes, io_kind(&e)));
            }
            Ok(Ok(n)) => n,
        };
        if n == 0 {
            return if res.status.is_some() { Ok(()) } else { Err("соединение закрыто без ответа".into()) };
        }
        res.bytes += n;
        if res.status.is_none() {
            head.extend_from_slice(&buf[..n.min(64)]);
            res.status = parse_status(&head);
        }
        if res.status.is_some() && res.bytes >= min_bytes {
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
        IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_unspecified() || v.is_link_local(),
        IpAddr::V6(v) => v.is_loopback() || v.is_unspecified(),
    };
    let suspicious = !secure.is_empty() && (system.is_empty() || system.iter().any(bogus));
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
        Target { id: "t".into(), group: "g".into(), host: "test.local".into(), path: "/".into(), min_bytes: min, weight: 1 }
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
        assert!(t.iter().any(|x| x.group == "youtube"));
        assert!(t.iter().all(|x| crate::lists::YOUTUBE.iter().chain(crate::lists::DISCORD).chain(crate::lists::OTHER)
            .any(|d| x.host == *d || x.host.ends_with(&format!(".{d}")))), "каждая цель должна попадать в список обхода");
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
