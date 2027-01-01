//! Локальный MTProto-прокси для Telegram Desktop через WebSocket.
//!
//! Схема (как в Flowseal/tg-ws-proxy, MIT):
//!
//! ```text
//! Telegram Desktop ──MTProto obfuscated2 (секрет dd…)──► 127.0.0.1:1443
//!     ──перешифровка──► WSS kws{DC}.web.telegram.org/apiws ──► Telegram
//! ```
//!
//! Снаружи соединение выглядит как обычный HTTPS к web.telegram.org — этим же
//! путём работает Telegram Web. Содержимое MTProto не расшифровывается:
//! прокси снимает только внешний слой обфускации и надевает новый.
//!
//! Если прямой путь закрыт по IP, соединение идёт через Cloudflare: к доменам, у которых
//! kwsN указывает на серверы Telegram (по умолчанию — домены автора tg-ws-proxy, можно
//! задать свой). Если WebSocket недоступен совсем, остаётся прямое TCP-соединение с DC.
//! Звонки (UDP) через прокси не идут.

use crate::probe::{getrandom_fill, resolve, tls_config};
use crate::util::hex;
use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use sha2::{Digest, Sha256};
use futures::stream::{FuturesUnordered, StreamExt};
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

type Ctr = ctr::Ctr128BE<Aes256>;
pub type Log = Arc<dyn Fn(String) + Send + Sync>;

pub const DEFAULT_PORT: u16 = 1443;
const HANDSHAKE_LEN: usize = 64;
const PROTO_POS: usize = 56;
const DC_POS: usize = 60;
const TAG_ABRIDGED: [u8; 4] = [0xef; 4];
const TAG_INTERMEDIATE: [u8; 4] = [0xee; 4];
const TAG_PADDED: [u8; 4] = [0xdd; 4];
/// Адрес веб-входа Telegram, принимающий WebSocket для DC 2 и 4.
const WEB_IP: &str = "149.154.167.220";
const DC_IPS: [(u16, &str); 5] = [
    (1, "149.154.175.50"),
    (2, "149.154.167.51"),
    (3, "149.154.175.100"),
    (4, "149.154.167.91"),
    (5, "149.154.171.5"),
];

/// Ссылка для Telegram Desktop. Префикс dd включает «случайное заполнение»:
/// так длины пакетов не выдают MTProto.
pub fn link(port: u16, secret: &[u8; 16]) -> String {
    format!("tg://proxy?server=127.0.0.1&port={port}&secret=dd{}", hex(secret))
}

pub fn new_secret() -> [u8; 16] {
    let mut s = [0u8; 16];
    getrandom_fill(&mut s);
    s
}

// ---------------- обфускация ----------------

#[derive(Debug, Clone, PartialEq)]
pub struct Handshake {
    /// Номер DC; отрицательный — медиа-DC.
    pub dc: i16,
    pub proto: [u8; 4],
    prekey_iv: [u8; 48],
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn ctr(key: &[u8], iv: &[u8]) -> Ctr {
    Ctr::new_from_slices(key, iv).expect("размер ключа AES-256-CTR")
}

/// Разобрать первые 64 байта от клиента. None — неверный секрет или протокол.
pub fn parse_client_init(init: &[u8; HANDSHAKE_LEN], secret: &[u8; 16]) -> Option<Handshake> {
    let mut prekey_iv = [0u8; 48];
    prekey_iv.copy_from_slice(&init[8..56]);
    let key = sha256(&[&prekey_iv[..32], secret]);
    let mut dec = ctr(&key, &prekey_iv[32..]);
    let mut buf = *init;
    dec.apply_keystream(&mut buf);
    let mut proto = [0u8; 4];
    proto.copy_from_slice(&buf[PROTO_POS..PROTO_POS + 4]);
    if ![TAG_ABRIDGED, TAG_INTERMEDIATE, TAG_PADDED].contains(&proto) {
        return None;
    }
    let dc = i16::from_le_bytes([buf[DC_POS], buf[DC_POS + 1]]);
    Some(Handshake { dc, proto, prekey_iv })
}

/// Новое начало соединения к Telegram (обычная обфускация без секрета).
pub fn relay_init(proto: [u8; 4], dc: i16) -> [u8; HANDSHAKE_LEN] {
    const RESERVED: [[u8; 4]; 7] = [*b"HEAD", *b"POST", *b"GET ", [0xee; 4], [0xdd; 4], [0x16, 0x03, 0x01, 0x02], *b"OPTI"];
    let mut rnd = [0u8; HANDSHAKE_LEN];
    loop {
        getrandom_fill(&mut rnd);
        let start: [u8; 4] = rnd[..4].try_into().unwrap();
        if rnd[0] != 0xef && !RESERVED.contains(&start) && rnd[4..8] != [0, 0, 0, 0] {
            break;
        }
    }
    let mut enc = ctr(&rnd[8..40], &rnd[40..56]);
    let mut encrypted = rnd;
    enc.apply_keystream(&mut encrypted);
    let mut tail = [0u8; 8];
    tail[..4].copy_from_slice(&proto);
    tail[4..6].copy_from_slice(&dc.to_le_bytes());
    getrandom_fill(&mut tail[6..]);
    for i in 0..8 {
        // ключевой поток в позиции 56+i = encrypted ^ plain
        rnd[PROTO_POS + i] = tail[i] ^ encrypted[PROTO_POS + i] ^ rnd[PROTO_POS + i];
    }
    rnd
}

pub struct Ciphers {
    /// Расшифровка того, что шлёт клиент.
    pub clt_dec: Ctr,
    /// Шифрование того, что уходит клиенту.
    pub clt_enc: Ctr,
    /// Шифрование того, что уходит в Telegram.
    pub tg_enc: Ctr,
    /// Расшифровка того, что приходит из Telegram.
    pub tg_dec: Ctr,
}

pub fn ciphers(h: &Handshake, secret: &[u8; 16], relay: &[u8; HANDSHAKE_LEN]) -> Ciphers {
    let mut clt_dec = ctr(&sha256(&[&h.prekey_iv[..32], secret]), &h.prekey_iv[32..]);
    let mut rev = h.prekey_iv;
    rev.reverse();
    let clt_enc = ctr(&sha256(&[&rev[..32], secret]), &rev[32..]);
    let mut tg_enc = ctr(&relay[8..40], &relay[40..56]);
    let mut rrev = [0u8; 48];
    rrev.copy_from_slice(&relay[8..56]);
    rrev.reverse();
    let tg_dec = ctr(&rrev[..32], &rrev[32..]);
    // Первые 64 байта уже «потрачены» на начало соединения.
    let mut skip = [0u8; HANDSHAKE_LEN];
    clt_dec.apply_keystream(&mut skip);
    let mut skip = [0u8; HANDSHAKE_LEN];
    tg_enc.apply_keystream(&mut skip);
    Ciphers { clt_dec, clt_enc, tg_enc, tg_dec }
}

// ---------------- разбиение на пакеты MTProto ----------------

/// Делит поток на целые транспортные пакеты MTProto, чтобы каждый ушёл
/// отдельным сообщением WebSocket (так делает Telegram Web).
pub struct Splitter {
    proto: [u8; 4],
    cipher: Vec<u8>,
    plain: Vec<u8>,
    disabled: bool,
}

impl Splitter {
    pub fn new(proto: [u8; 4]) -> Self {
        Splitter { proto, cipher: Vec::new(), plain: Vec::new(), disabled: false }
    }

    pub fn split(&mut self, cipher: &[u8], plain: &[u8]) -> Vec<Vec<u8>> {
        if self.disabled {
            return vec![cipher.to_vec()];
        }
        self.cipher.extend_from_slice(cipher);
        self.plain.extend_from_slice(plain);
        let mut out = Vec::new();
        let mut off = 0;
        while off < self.cipher.len() {
            match self.next_len(off) {
                None => break,
                Some(0) => {
                    // Непонятный формат: дальше просто пересылаем как есть.
                    out.push(self.cipher[off..].to_vec());
                    off = self.cipher.len();
                    self.disabled = true;
                }
                Some(n) => {
                    out.push(self.cipher[off..off + n].to_vec());
                    off += n;
                }
            }
        }
        self.cipher.drain(..off);
        self.plain.drain(..off);
        out
    }

    pub fn flush(&mut self) -> Option<Vec<u8>> {
        self.plain.clear();
        (!self.cipher.is_empty()).then(|| std::mem::take(&mut self.cipher))
    }

    fn next_len(&self, off: usize) -> Option<usize> {
        let p = &self.plain[off..];
        let (hdr, len) = if self.proto == TAG_ABRIDGED {
            let first = *p.first()?;
            if first == 0x7f || first == 0xff {
                if p.len() < 4 {
                    return None;
                }
                (4, u32::from_le_bytes([p[1], p[2], p[3], 0]) as usize * 4)
            } else {
                (1, (first & 0x7f) as usize * 4)
            }
        } else {
            if p.len() < 4 {
                return None;
            }
            (4, (u32::from_le_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff) as usize)
        };
        if len == 0 {
            return Some(0);
        }
        (p.len() >= hdr + len).then_some(hdr + len)
    }
}

// ---------------- WebSocket-клиент ----------------

/// Поток до Telegram: TLS или, если TLS до Cloudflare режут, обычный TCP.
/// Внутри всё равно зашифрованный MTProto.
trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type Io = Box<dyn Stream>;
type Ws = (WsReader<ReadHalf<Io>>, WsWriter<WriteHalf<Io>>);

pub struct WsReader<R> {
    rd: R,
    buf: Vec<u8>,
}

pub struct WsWriter<W> {
    wr: W,
}

impl<W: AsyncWrite + Unpin> WsWriter<W> {
    pub fn new(wr: W) -> Self {
        WsWriter { wr }
    }

    pub async fn send(&mut self, opcode: u8, data: &[u8]) -> std::io::Result<()> {
        let mut f = Vec::with_capacity(data.len() + 14);
        f.push(0x80 | opcode);
        let n = data.len();
        if n < 126 {
            f.push(0x80 | n as u8);
        } else if n < 65536 {
            f.push(0x80 | 126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            f.push(0x80 | 127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        getrandom_fill(&mut mask);
        f.extend_from_slice(&mask);
        f.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.wr.write_all(&f).await
    }

    pub async fn send_binary(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.send(0x2, data).await
    }
}

pub enum WsEvent {
    Data(Vec<u8>),
    Ping(Vec<u8>),
    Close,
}

impl<R: AsyncRead + Unpin> WsReader<R> {
    pub fn new(rd: R, leftover: Vec<u8>) -> Self {
        WsReader { rd, buf: leftover }
    }

    async fn need(&mut self, n: usize) -> std::io::Result<()> {
        while self.buf.len() < n {
            let mut chunk = [0u8; 16384];
            let k = self.rd.read(&mut chunk).await?;
            if k == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            self.buf.extend_from_slice(&chunk[..k]);
        }
        Ok(())
    }

    pub async fn next(&mut self) -> std::io::Result<WsEvent> {
        self.need(2).await?;
        let opcode = self.buf[0] & 0x0f;
        let masked = self.buf[1] & 0x80 != 0;
        let mut len = (self.buf[1] & 0x7f) as usize;
        let mut hdr = 2;
        if len == 126 {
            self.need(4).await?;
            len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
            hdr = 4;
        } else if len == 127 {
            self.need(10).await?;
            len = u64::from_be_bytes(self.buf[2..10].try_into().unwrap()) as usize;
            hdr = 10;
        }
        if len > 16 * 1024 * 1024 {
            return Err(std::io::Error::other("слишком большое сообщение WebSocket"));
        }
        let mask_at = hdr;
        if masked {
            hdr += 4;
        }
        self.need(hdr + len).await?;
        let mut data: Vec<u8> = self.buf[hdr..hdr + len].to_vec();
        if masked {
            let m: [u8; 4] = self.buf[mask_at..mask_at + 4].try_into().unwrap();
            data.iter_mut().enumerate().for_each(|(i, b)| *b ^= m[i % 4]);
        }
        self.buf.drain(..hdr + len);
        Ok(match opcode {
            0x0..=0x2 => WsEvent::Data(data),
            0x8 => WsEvent::Close,
            0x9 => WsEvent::Ping(data),
            _ => WsEvent::Data(Vec::new()), // pong и прочее — пропускаем
        })
    }
}

async fn ws_connect(ip: IpAddr, host: &str, path: &str) -> Result<Ws, String> {
    ws_connect_to(SocketAddr::new(ip, 443), host, path, true).await
}

async fn ws_connect_to(addr: SocketAddr, host: &str, path: &str, secure: bool) -> Result<Ws, String> {
    let tcp = timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .map_err(|_| "таймаут TCP".to_string())?
        .map_err(|e| format!("TCP: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let mut tls: Io = if secure {
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| "имя хоста")?;
        Box::new(
            timeout(Duration::from_secs(6), TlsConnector::from(tls_config()).connect(name, tcp))
                .await
                .map_err(|_| "таймаут TLS".to_string())?
                .map_err(|e| format!("TLS: {e}"))?,
        )
    } else {
        Box::new(tcp)
    };
    let mut key = [0u8; 16];
    getrandom_fill(&mut key);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\nOrigin: https://web.telegram.org\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36\r\n\r\n",
        crate::util::base64(&key)
    );
    tls.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut head = Vec::new();
    let end = loop {
        let mut b = [0u8; 4096];
        let n = timeout(Duration::from_secs(6), tls.read(&mut b)).await.map_err(|_| "нет ответа WebSocket".to_string())?.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("соединение закрыто".into());
        }
        head.extend_from_slice(&b[..n]);
        if let Some(p) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if head.len() > 16384 {
            return Err("слишком длинный ответ".into());
        }
    };
    let status = String::from_utf8_lossy(&head[..end.min(64)]).lines().next().unwrap_or("").to_string();
    if !status.contains(" 101") {
        return Err(format!("ответ {status}"));
    }
    let leftover = head[end..].to_vec();
    let (rd, wr) = tokio::io::split(tls);
    Ok((WsReader::new(rd, leftover), WsWriter::new(wr)))
}

// ---------------- сервер ----------------

enum Upstream {
    Ws(WsReader<ReadHalf<Io>>, WsWriter<WriteHalf<Io>>),
    Tcp(TcpStream),
}

/// Каким путём идти до Telegram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    /// Напрямую, а если не выходит — через Cloudflare.
    #[default]
    Auto,
    Direct,
    Cloudflare,
}

/// Состояние для интерфейса.
#[derive(Default)]
pub struct Stats {
    pub active: AtomicU32,
    pub total: AtomicU32,
    pub down: AtomicU64,
    /// Последнее соединение пошло через Cloudflare.
    pub via_cf: AtomicBool,
}

/// Общее для всех соединений прокси.
struct Hub {
    route: Route,
    /// Последний рабочий прямой путь для (DC, медиа).
    cache: Mutex<HashMap<(u16, bool), (IpAddr, String)>>,
    /// До какого момента не пробовать прямой путь: он недавно не сработал.
    direct_off: Mutex<HashMap<(u16, bool), Instant>>,
    cf: Mutex<Vec<String>>,
    /// Домен, который сработал последним, пробуется первым.
    cf_last: Mutex<Option<String>>,
    stats: Arc<Stats>,
    log: Log,
}

const DIRECT_COOLDOWN: Duration = Duration::from_secs(120);
/// Фора прямому пути, прежде чем параллельно пробовать Cloudflare.
const CF_DELAY: Duration = Duration::from_millis(2500);

/// Прямой WebSocket-вход Telegram.
async fn direct(hub: &Hub, dc: u16, media: bool, test: bool) -> Result<Ws, String> {
    let wdc = if dc == 203 { 2 } else { dc };
    let mut domains = Vec::new();
    if media {
        domains.push(format!("kws{wdc}-1.web.telegram.org"));
    }
    domains.push(format!("kws{wdc}.web.telegram.org"));
    let path = if test { "/apiws_test" } else { "/apiws" };

    let mut routes: Vec<(IpAddr, String)> = Vec::new();
    if let Some(r) = hub.cache.lock().unwrap().get(&(dc, media)).cloned() {
        routes.push(r);
    }
    let web: IpAddr = WEB_IP.parse().unwrap();
    for d in &domains {
        routes.push((web, d.clone()));
    }
    for d in &domains {
        if let Some(ip) = resolve(d).await.into_iter().find(|ip| *ip != web) {
            routes.push((ip, d.clone()));
        }
    }
    let mut seen = std::collections::HashSet::new();
    routes.retain(|r| seen.insert(r.clone()));
    let mut errors = Vec::new();
    for (ip, d) in routes {
        match ws_connect(ip, &d, path).await {
            Ok(ws) => {
                hub.cache.lock().unwrap().insert((dc, media), (ip, d));
                return Ok(ws);
            }
            Err(e) => errors.push(format!("{d}@{ip}: {e}")),
        }
    }
    hub.cache.lock().unwrap().remove(&(dc, media));
    Err(errors.join("; "))
}

/// Через Cloudflare: домены, у которых kwsN указывает на серверы Telegram. Следующий домен
/// пробуется через секунду после предыдущего, побеждает первый ответивший.
async fn cloudflare(hub: &Hub, dc: u16) -> Result<Ws, String> {
    let mut list = hub.cf.lock().unwrap().clone();
    list.shuffle(&mut rand::thread_rng());
    if let Some(l) = hub.cf_last.lock().unwrap().clone().filter(|l| list.contains(l)) {
        list.retain(|d| *d != l);
        list.insert(0, l);
    }
    list.truncate(5);
    if list.is_empty() {
        return Err("нет доменов Cloudflare".into());
    }
    // Последняя попытка — без TLS: иногда режут именно его.
    let plain = list[0].clone();
    let mut tries: FuturesUnordered<_> = list
        .into_iter()
        .map(|d| (d, true))
        .chain([(plain, false)])
        .enumerate()
        .map(|(i, (d, secure))| async move {
            tokio::time::sleep(Duration::from_secs(i as u64)).await;
            let host = format!("kws{dc}.{d}");
            let ip = *resolve(&host).await.first().ok_or("домен Cloudflare не найден")?;
            let port = if secure { 443 } else { 80 };
            ws_connect_to(SocketAddr::new(ip, port), &host, "/apiws", secure).await.map(|ws| (ws, d))
        })
        .collect();
    let mut last = String::new();
    while let Some(r) = tries.next().await {
        match r {
            Ok((ws, d)) => {
                *hub.cf_last.lock().unwrap() = Some(d);
                return Ok(ws);
            }
            Err(e) => last = e,
        }
    }
    Err(format!("Cloudflare: {last}"))
}

/// Какой путь ответил первым: основной или запасной. Запасной стартует после задержки
/// либо сразу, как только основной отказал.
async fn race<T>(
    main: impl Future<Output = Result<T, String>>,
    spare: impl Future<Output = Result<T, String>>,
    delay: Duration,
) -> Result<(T, bool), (String, String)> {
    tokio::pin!(main, spare);
    let early = tokio::select! {
        r = &mut main => Some(r),
        _ = tokio::time::sleep(delay) => None,
    };
    match early {
        Some(Ok(x)) => Ok((x, false)),
        Some(Err(a)) => spare.await.map(|x| (x, true)).map_err(|b| (a, b)),
        None => tokio::select! {
            r = &mut main => match r {
                Ok(x) => Ok((x, false)),
                Err(a) => spare.await.map(|x| (x, true)).map_err(|b| (a, b)),
            },
            r = &mut spare => match r {
                Ok(x) => Ok((x, true)),
                Err(b) => main.await.map(|x| (x, false)).map_err(|a| (a, b)),
            },
        },
    }
}

async fn connect_upstream(hub: &Hub, dc: u16, media: bool, test: bool) -> Result<Upstream, String> {
    let key = (dc, media);
    let skip_direct = hub.direct_off.lock().unwrap().get(&key).is_some_and(|t| Instant::now() < *t);
    // У тестовых серверов нет доменов на Cloudflare.
    let cf = hub.route != Route::Direct && !test;
    let found = match (hub.route, cf) {
        (Route::Cloudflare, true) => cloudflare(hub, dc).await.map(|w| (w, true)),
        (Route::Auto, true) if skip_direct => cloudflare(hub, dc).await.map(|w| (w, true)),
        (Route::Auto, true) => race(direct(hub, dc, media, test), cloudflare(hub, dc), CF_DELAY).await.map_err(|(a, b)| format!("{a}; {b}")),
        _ => direct(hub, dc, media, test).await.map(|w| (w, false)),
    };
    let error = match found {
        Ok(((r, w), via_cf)) => {
            if via_cf && hub.route == Route::Auto && !skip_direct {
                hub.direct_off.lock().unwrap().insert(key, Instant::now() + DIRECT_COOLDOWN);
            }
            if hub.stats.via_cf.swap(via_cf, Ordering::Relaxed) != via_cf || hub.stats.total.load(Ordering::Relaxed) <= 1 {
                (hub.log)(format!("[tg] DC{dc}: соединение {}", if via_cf { "через Cloudflare" } else { "напрямую" }));
            }
            return Ok(Upstream::Ws(r, w));
        }
        Err(e) => e,
    };
    hub.direct_off.lock().unwrap().remove(&key);
    let wdc = if dc == 203 { 2 } else { dc };
    if hub.route != Route::Cloudflare && !test {
        if let Some((_, ip)) = DC_IPS.iter().find(|(n, _)| *n == wdc) {
            let addr: SocketAddr = format!("{ip}:443").parse().unwrap();
            if let Ok(Ok(s)) = timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
                let _ = s.set_nodelay(true);
                hub.stats.via_cf.store(false, Ordering::Relaxed);
                (hub.log)(format!("[tg] DC{dc}: WebSocket недоступен ({error}), прямое соединение"));
                return Ok(Upstream::Tcp(s));
            }
        }
    }
    Err(format!("DC{dc}: нет пути — {error}"))
}

/// Проверка маршрутов для интерфейса: (напрямую, через Cloudflare).
pub async fn test_routes(cf_domain: &str) -> (bool, bool) {
    let hub = Hub::new(Route::Auto, cf_domain, Arc::default(), Arc::new(|_| {}));
    let d = async {
        let (a, b) = tokio::join!(direct(&hub, 2, false, false), direct(&hub, 4, false, false));
        a.is_ok() || b.is_ok()
    };
    tokio::join!(d, async { cloudflare(&hub, 2).await.is_ok() })
}

// ---------------- домены Cloudflare ----------------

/// Домены автора tg-ws-proxy, записанные так же, как в его репозитории.
const CF_ENCODED: &[&str] = &[
    "virkgj.com", "vmmzovy.com", "mkuosckvso.com", "zaewayzmplad.com", "twdmbzcm.com", "awzwsldi.com",
    "clngqrflngqin.com", "tjacxbqtj.com", "bxaxtxmrw.com", "dmohrsgmohcrwb.com", "vwbmtmoi.com", "khgrre.com",
    "ulihssf.com", "tmhqsdqmfpmk.com", "xwuwoqbm.com", "orgcnunpj.com", "zhkuldz.com", "zypoljnslxa.com",
    "efabnxaowuzs.com", "zaftuzsftqdq.com",
];
const CF_LIST_HOST: &str = "raw.githubusercontent.com";
const CF_LIST_PATH: &str = "/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt";
const CF_REFRESH: Duration = Duration::from_secs(6 * 3600);

/// Сдвиг букв на их количество в имени; зона .com означает .co.uk.
fn cf_decode(s: &str) -> Option<String> {
    let p = s.trim().to_ascii_lowercase();
    let p = p.strip_suffix(".com")?;
    let n = p.bytes().filter(u8::is_ascii_alphabetic).count() as i32;
    let d: String = p
        .bytes()
        .map(|c| if c.is_ascii_lowercase() { (b'a' + (c as i32 - 'a' as i32 - n).rem_euclid(26) as u8) as char } else { c as char })
        .collect();
    crate::lists::normalize(&format!("{d}.co.uk"))
}

/// Домены запасного маршрута: свой, если задан, иначе встроенный список.
pub fn cf_domains(own: &str) -> Vec<String> {
    match crate::lists::normalize(own) {
        Some(d) => vec![d],
        None => CF_ENCODED.iter().filter_map(|s| cf_decode(s)).collect(),
    }
}

impl Hub {
    fn new(route: Route, cf_domain: &str, stats: Arc<Stats>, log: Log) -> Hub {
        Hub {
            route,
            cache: Mutex::default(),
            direct_off: Mutex::default(),
            cf: Mutex::new(cf_domains(cf_domain)),
            cf_last: Mutex::new(None),
            stats,
            log,
        }
    }

    /// Домены время от времени меняются: берём свежий список автора. Не вышло — остаются прежние.
    async fn refresh_cf(&self) {
        let Some(text) = crate::probe::https_text(CF_LIST_HOST, CF_LIST_PATH).await else { return };
        let fresh: Vec<String> = text.lines().filter(|l| !l.starts_with('#')).filter_map(cf_decode).collect();
        if fresh.len() >= 3 {
            *self.cf.lock().unwrap() = fresh;
        }
    }
}

/// Считает соединение открытым, пока жив.
struct Active(Arc<Stats>);
impl Active {
    fn new(s: &Arc<Stats>) -> Self {
        s.active.fetch_add(1, Ordering::Relaxed);
        s.total.fetch_add(1, Ordering::Relaxed);
        Active(s.clone())
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn handle_client(mut client: TcpStream, secret: [u8; 16], hub: Arc<Hub>) {
    let log = &hub.log;
    let _ = client.set_nodelay(true);
    let mut init = [0u8; HANDSHAKE_LEN];
    if !matches!(timeout(Duration::from_secs(10), client.read_exact(&mut init)).await, Ok(Ok(_))) {
        return;
    }
    let Some(h) = parse_client_init(&init, &secret) else {
        log("[tg] неверный секрет: обновите прокси в Telegram кнопкой «Подключить»".into());
        return;
    };
    let mut dc = h.dc.unsigned_abs();
    let media = h.dc < 0;
    let test = dc >= 10000;
    if test {
        dc -= 10000;
    }
    let relay = relay_init(h.proto, if media { -(dc as i16) } else { dc as i16 });
    let Ciphers { mut clt_dec, mut clt_enc, mut tg_enc, mut tg_dec } = ciphers(&h, &secret, &relay);

    let _active = Active::new(&hub.stats);
    let up = match connect_upstream(&hub, dc, media, test).await {
        Ok(x) => x,
        Err(e) => {
            log(format!("[tg] {e}"));
            return;
        }
    };
    let stats = hub.stats.clone();
    let (mut crd, mut cwr) = client.into_split();
    match up {
        Upstream::Ws(mut wrd, wwr) => {
            let wwr = Arc::new(tokio::sync::Mutex::new(wwr));
            if wwr.lock().await.send_binary(&relay).await.is_err() {
                return;
            }
            let w_up = wwr.clone();
            let proto = h.proto;
            let up = async move {
                let mut sp = Splitter::new(proto);
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = match crd.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            if let Some(t) = sp.flush() {
                                let _ = w_up.lock().await.send_binary(&t).await;
                            }
                            return;
                        }
                        Ok(n) => n,
                    };
                    let mut plain = buf[..n].to_vec();
                    clt_dec.apply_keystream(&mut plain);
                    let mut enc = plain.clone();
                    tg_enc.apply_keystream(&mut enc);
                    for part in sp.split(&enc, &plain) {
                        if w_up.lock().await.send_binary(&part).await.is_err() {
                            return;
                        }
                    }
                }
            };
            let down = async move {
                loop {
                    match wrd.next().await {
                        Ok(WsEvent::Data(mut d)) => {
                            if d.is_empty() {
                                continue;
                            }
                            stats.down.fetch_add(d.len() as u64, Ordering::Relaxed);
                            tg_dec.apply_keystream(&mut d);
                            clt_enc.apply_keystream(&mut d);
                            if cwr.write_all(&d).await.is_err() {
                                return;
                            }
                        }
                        Ok(WsEvent::Ping(p)) => {
                            let _ = wwr.lock().await.send(0xA, &p).await;
                        }
                        Ok(WsEvent::Close) | Err(_) => return,
                    }
                }
            };
            tokio::select! { _ = up => {}, _ = down => {} }
        }
        Upstream::Tcp(s) => {
            let (mut trd, mut twr) = s.into_split();
            if twr.write_all(&relay).await.is_err() {
                return;
            }
            let up = async move {
                let mut buf = vec![0u8; 65536];
                while let Ok(n) = crd.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    let d = &mut buf[..n];
                    clt_dec.apply_keystream(d);
                    tg_enc.apply_keystream(d);
                    if twr.write_all(d).await.is_err() {
                        return;
                    }
                }
            };
            let down = async move {
                let mut buf = vec![0u8; 65536];
                while let Ok(n) = trd.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    stats.down.fetch_add(n as u64, Ordering::Relaxed);
                    let d = &mut buf[..n];
                    tg_dec.apply_keystream(d);
                    clt_enc.apply_keystream(d);
                    if cwr.write_all(d).await.is_err() {
                        return;
                    }
                }
            };
            tokio::select! { _ = up => {}, _ = down => {} }
        }
    }
}

/// Работающий прокси. При удалении (или stop) закрывает порт и все соединения.
pub struct TgProxy {
    task: tokio::task::JoinHandle<()>,
    pub port: u16,
    pub stats: Arc<Stats>,
}

impl TgProxy {
    pub async fn start(port: u16, secret: [u8; 16], route: Route, cf_domain: &str, log: Log) -> Result<TgProxy, String> {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|e| format!("порт {port} занят или недоступен: {e}. Закройте другую программу-прокси для Telegram (например tg-ws-proxy)."))?;
        log(format!("[tg] прокси для Telegram запущен на 127.0.0.1:{port}"));
        let stats: Arc<Stats> = Arc::default();
        let hub = Arc::new(Hub::new(route, cf_domain, stats.clone(), log));
        let refresh = route != Route::Direct && crate::lists::normalize(cf_domain).is_none();
        let task = tokio::spawn(async move {
            let mut clients = tokio::task::JoinSet::new();
            let h = hub.clone();
            let updater = async move {
                while refresh {
                    h.refresh_cf().await;
                    tokio::time::sleep(CF_REFRESH).await;
                }
                std::future::pending::<()>().await
            };
            tokio::pin!(updater);
            loop {
                tokio::select! {
                    acc = listener.accept() => {
                        if let Ok((s, _)) = acc {
                            clients.spawn(handle_client(s, secret, hub.clone()));
                        }
                    }
                    Some(_) = clients.join_next(), if !clients.is_empty() => {}
                    _ = &mut updater => {}
                }
            }
        });
        Ok(TgProxy { task, port, stats })
    }

    pub fn stop(&self) {
        self.task.abort();
    }
}

impl Drop for TgProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Начало соединения так, как его делает Telegram Desktop для прокси с секретом.
    fn client_init(secret: &[u8; 16], proto: [u8; 4], dc: i16) -> ([u8; 64], Ctr, Ctr) {
        let mut init = [0u8; 64];
        getrandom_fill(&mut init);
        init[0] = 0x55;
        init[56..60].copy_from_slice(&proto);
        init[60..62].copy_from_slice(&dc.to_le_bytes());
        let mut enc = ctr(&sha256(&[&init[8..40], secret]), &init[40..56]);
        let mut e = init;
        enc.apply_keystream(&mut e);
        init[56..64].copy_from_slice(&e[56..64]);
        let mut rev = [0u8; 48];
        rev.copy_from_slice(&init[8..56]);
        rev.reverse();
        let dec = ctr(&sha256(&[&rev[..32], secret]), &rev[32..]);
        (init, enc, dec)
    }

    #[test]
    fn handshake_and_reencryption_roundtrip() {
        let secret = new_secret();
        let (init, mut cl_enc, mut cl_dec) = client_init(&secret, TAG_PADDED, -4);
        let h = parse_client_init(&init, &secret).expect("рукопожатие");
        assert_eq!(h.dc, -4);
        assert_eq!(h.proto, TAG_PADDED);
        assert!(parse_client_init(&init, &new_secret()).is_none(), "чужой секрет не должен подходить");

        let relay = relay_init(h.proto, h.dc);
        // «Сервер Telegram» разбирает начало без секрета.
        let mut srv_dec = ctr(&relay[8..40], &relay[40..56]);
        let mut r = relay;
        srv_dec.apply_keystream(&mut r);
        assert_eq!(&r[56..60], &TAG_PADDED);
        assert_eq!(i16::from_le_bytes([r[60], r[61]]), -4);
        let mut rrev = [0u8; 48];
        rrev.copy_from_slice(&relay[8..56]);
        rrev.reverse();
        let mut srv_enc = ctr(&rrev[..32], &rrev[32..]);

        let mut c = ciphers(&h, &secret, &relay);
        // клиент → прокси → сервер
        let msg = b"hello telegram, this is mtproto".to_vec();
        let mut wire = msg.clone();
        cl_enc.apply_keystream(&mut wire);
        c.clt_dec.apply_keystream(&mut wire);
        assert_eq!(wire, msg);
        c.tg_enc.apply_keystream(&mut wire);
        srv_dec.apply_keystream(&mut wire);
        assert_eq!(wire, msg);
        // сервер → прокси → клиент
        let reply = b"reply from dc".to_vec();
        let mut wire = reply.clone();
        srv_enc.apply_keystream(&mut wire);
        c.tg_dec.apply_keystream(&mut wire);
        c.clt_enc.apply_keystream(&mut wire);
        cl_dec.apply_keystream(&mut wire);
        assert_eq!(wire, reply);
    }

    #[test]
    fn splitter_intermediate_and_abridged() {
        let mut s = Splitter::new(TAG_INTERMEDIATE);
        let mut plain = Vec::new();
        plain.extend_from_slice(&8u32.to_le_bytes());
        plain.extend_from_slice(&[1; 8]);
        plain.extend_from_slice(&4u32.to_le_bytes());
        plain.extend_from_slice(&[2; 2]); // неполный второй пакет
        let parts = s.split(&plain, &plain);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].len(), 12);
        let parts = s.split(&[2, 2], &[2, 2]);
        assert_eq!(parts, vec![vec![4, 0, 0, 0, 2, 2, 2, 2]]);

        let mut a = Splitter::new(TAG_ABRIDGED);
        let mut p = vec![2u8];
        p.extend_from_slice(&[9; 8]);
        p.extend_from_slice(&[0x7f, 1, 0, 0]);
        p.extend_from_slice(&[7; 4]);
        let parts = a.split(&p, &p);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1].len(), 8);
    }

    #[tokio::test]
    async fn websocket_frames_roundtrip() {
        let (a, b) = tokio::io::duplex(1 << 20);
        let mut w = WsWriter::new(a);
        let mut r = WsReader::new(b, Vec::new());
        let big = vec![42u8; 70_000];
        w.send_binary(b"small").await.unwrap();
        w.send_binary(&big).await.unwrap();
        w.send(0x9, b"p").await.unwrap();
        assert!(matches!(r.next().await.unwrap(), WsEvent::Data(d) if d == b"small"));
        assert!(matches!(r.next().await.unwrap(), WsEvent::Data(d) if d == big));
        assert!(matches!(r.next().await.unwrap(), WsEvent::Ping(p) if p == b"p"));
    }

    #[test]
    fn cloudflare_domains() {
        let d = cf_domains("");
        assert_eq!(d.len(), CF_ENCODED.len());
        assert_eq!(d[0], "pclead.co.uk");
        assert_eq!(cf_domains("https://My.Example.com/"), vec!["my.example.com"]);
        assert_eq!(cf_decode("плохо.com"), None);
        assert_eq!(cf_decode("abc.org"), None);
    }

    #[tokio::test(start_paused = true)]
    async fn spare_route_is_used_only_when_needed() {
        let after = |ms: u64, r: Result<&'static str, &'static str>| async move {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            r.map_err(String::from)
        };
        let d = Duration::from_millis(2500);
        assert_eq!(race(after(500, Ok("a")), after(10, Ok("b")), d).await, Ok(("a", false)));
        // Прямой путь молчит — не ждём его таймаута.
        let t = tokio::time::Instant::now();
        assert_eq!(race(after(20_000, Err("x")), after(300, Ok("b")), d).await, Ok(("b", true)));
        assert!(t.elapsed() < Duration::from_secs(3));
        // Прямой отказал сразу — запасной стартует без паузы.
        let t = tokio::time::Instant::now();
        assert_eq!(race(after(50, Err("x")), after(300, Ok("b")), d).await, Ok(("b", true)));
        assert!(t.elapsed() < Duration::from_millis(400));
        assert_eq!(race(after(4000, Ok("a")), after(10, Err("y")), d).await, Ok(("a", false)));
        assert_eq!(race(after(1, Err("x")), after(1, Err("y")), d).await, Err(("x".into(), "y".into())));
    }

    /// Весь путь: «Telegram Desktop» → прокси → WebSocket-сервер → обратно.
    #[tokio::test]
    async fn client_to_websocket_and_back() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                req.push(s.read_u8().await.unwrap());
            }
            assert!(String::from_utf8_lossy(&req).starts_with("GET /apiws HTTP/1.1\r\nHost: kws2.test"));
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n").await.unwrap();
            let (r, w) = s.into_split();
            let mut r = WsReader::new(r, Vec::new());
            let Ok(WsEvent::Data(init)) = r.next().await else { panic!() };
            let mut w = WsWriter::new(w);
            w.send_binary(&init).await.unwrap();
            init.len()
        });
        let (mut r, mut w) = ws_connect_to(addr, "kws2.test", "/apiws", false).await.unwrap_or_else(|e| panic!("{e}"));
        w.send_binary(&relay_init(TAG_PADDED, 2)).await.unwrap();
        assert!(matches!(r.next().await.unwrap(), WsEvent::Data(d) if d.len() == 64));
        assert_eq!(srv.await.unwrap(), 64);
    }

    #[test]
    fn link_format() {
        let l = link(1443, &[0xab; 16]);
        assert_eq!(l, format!("tg://proxy?server=127.0.0.1&port=1443&secret=dd{}", "ab".repeat(16)));
    }
}
