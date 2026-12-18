//! Сборка командной строки winws2.
//!
//! Структура повторяет preset2_example.cmd из bol-van/zapret-win-bundle:
//! профиль HTTP, профиль TLS (меняется при подборе), профиль QUIC и профиль
//! для голосовых соединений Discord/STUN. Профили разделяются `--new`.

use crate::catalog::Strategy;
use std::path::{Path, PathBuf};

/// Где лежат файлы движка. Все пути абсолютные.
#[derive(Debug, Clone)]
pub struct EnginePaths {
    /// Папка с winws2.exe, cygwin1.dll, WinDivert.dll, WinDivert64.sys, lua\, files\, windivert.filter\
    pub dir: PathBuf,
    /// Сгенерированный список доменов, к которым применяется обход.
    pub hostlist: PathBuf,
}

impl EnginePaths {
    pub fn exe(&self) -> PathBuf {
        self.dir.join("winws2.exe")
    }
    fn p(&self, rel: &str) -> String {
        path_str(&self.dir.join(rel))
    }
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[derive(Debug, Clone)]
pub struct BuildOptions {
    /// Обходить QUIC (UDP 443) для доменов из списка.
    pub quic: bool,
    /// Обход для голосовых каналов Discord (STUN / discord ip discovery).
    pub discord_voice: bool,
    /// Режим проверки: высокий приоритет WinDivert, чтобы не мешал чужой winws.
    pub testing: bool,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self { quic: true, discord_voice: true, testing: false }
    }
}

pub fn build_args(paths: &EnginePaths, s: &Strategy, o: &BuildOptions) -> Vec<String> {
    let hostlist = format!("--hostlist={}", path_str(&paths.hostlist));
    let mut a: Vec<String> = Vec::new();

    if o.testing {
        a.push("--wf-priority=2000".into());
    }
    a.push("--wf-tcp-out=80,443".into());
    if o.quic {
        a.push(format!("--wf-raw-part=@{}", paths.p("windivert.filter/windivert_part.quic_initial_ietf.txt")));
    }
    if o.discord_voice {
        a.push(format!("--wf-raw-part=@{}", paths.p("windivert.filter/windivert_part.discord_media.txt")));
        a.push(format!("--wf-raw-part=@{}", paths.p("windivert.filter/windivert_part.stun.txt")));
    }
    a.push(format!("--lua-init=@{}", paths.p("lua/zapret-lib.lua")));
    a.push(format!("--lua-init=@{}", paths.p("lua/zapret-antidpi.lua")));
    a.push("--lua-init=fake_default_tls = tls_mod(fake_default_tls,'rnd,rndsni')".into());
    if o.quic {
        a.push(format!("--blob=quic_google:@{}", paths.p("files/quic_initial_www_google_com.bin")));
    }

    // HTTP (tcp/80)
    a.extend([
        "--filter-tcp=80".into(),
        "--filter-l7=http".into(),
        hostlist.clone(),
        "--out-range=-d10".into(),
        "--payload=http_req".into(),
        "--lua-desync=fake:blob=fake_default_http:ip_autottl=-2,3-20:tcp_md5".into(),
        "--lua-desync=fakedsplit:ip_autottl=-2,3-20:tcp_md5".into(),
        "--new".into(),
    ]);

    // TLS (tcp/443) — подбираемая часть
    a.extend([
        "--filter-tcp=443".into(),
        "--filter-l7=tls".into(),
        hostlist.clone(),
        "--out-range=-d10".into(),
    ]);
    for p in &s.pre {
        a.push(format!("--lua-desync={p}"));
    }
    a.push("--payload=tls_client_hello".into());
    for d in &s.desync {
        a.push(format!("--lua-desync={d}"));
    }

    if o.quic {
        a.extend([
            "--new".into(),
            "--filter-udp=443".into(),
            "--filter-l7=quic".into(),
            hostlist.clone(),
            "--payload=quic_initial".into(),
            "--lua-desync=fake:blob=quic_google:repeats=11".into(),
        ]);
    }
    if o.discord_voice {
        a.extend([
            "--new".into(),
            "--filter-l7=stun,discord".into(),
            "--payload=stun,discord_ip_discovery".into(),
            "--lua-desync=fake:blob=0x00000000000000000000000000000000:repeats=2".into(),
        ]);
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Catalog;

    #[test]
    fn builds_example_like_args() {
        let paths = EnginePaths { dir: "C:/E".into(), hostlist: "C:/E/list.txt".into() };
        let c = Catalog::embedded();
        let a = build_args(&paths, c.get("wssize-split").unwrap(), &BuildOptions::default());
        let joined = a.join(" ");
        assert!(joined.contains("--filter-tcp=443 --filter-l7=tls --hostlist=C:/E/list.txt --out-range=-d10 --lua-desync=wssize:wsize=1:scale=6 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld"));
        assert_eq!(a.iter().filter(|x| *x == "--new").count(), 3);
        assert!(!joined.contains("wf-priority"));
    }
}
