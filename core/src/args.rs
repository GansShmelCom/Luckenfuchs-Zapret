//! Сборка командной строки winws2.
//!
//! Структура повторяет preset2_example.cmd из bol-van/zapret-win-bundle,
//! но TLS-профилей несколько: по одному на группу (YouTube, Discord,
//! Telegram, сайты), у каждого свой список доменов и своя стратегия.
//! Профили разделяются `--new`; соединение попадает в первый подходящий.

use crate::catalog::Strategy;
use crate::lists::Group;
use std::path::{Path, PathBuf};

/// Где лежат файлы движка. Все пути абсолютные.
#[derive(Debug, Clone)]
pub struct EnginePaths {
    /// Папка с winws2.exe, cygwin1.dll, WinDivert.dll, WinDivert64.sys, lua\, files\, windivert.filter\
    pub dir: PathBuf,
    /// Папка со списками доменов групп (youtube.txt, discord.txt, …).
    pub lists: PathBuf,
}

impl EnginePaths {
    pub fn exe(&self) -> PathBuf {
        self.dir.join("winws2.exe")
    }
    pub fn hostlist(&self, g: Group) -> PathBuf {
        self.lists.join(g.list_file())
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

pub fn build_args(paths: &EnginePaths, profiles: &[(Group, &Strategy)], o: &BuildOptions) -> Vec<String> {
    let hl = |g: Group| format!("--hostlist={}", path_str(&paths.hostlist(g)));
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
    // ClientHello с именем www.google.com: шаблон для seqovl_pattern=tls_google.
    a.push("--lua-init=tls_google = tls_mod(fake_default_tls,'sni=www.google.com')".into());
    if o.quic {
        a.push(format!("--blob=quic_google:@{}", paths.p("files/quic_initial_www_google_com.bin")));
    }

    // HTTP (tcp/80) — для всех групп одна проверенная стратегия.
    a.extend(["--filter-tcp=80".into(), "--filter-l7=http".into()]);
    a.extend(Group::ALL.iter().map(|g| hl(*g)));
    a.extend([
        "--out-range=-d10".into(),
        "--payload=http_req".into(),
        "--lua-desync=fake:blob=fake_default_http:ip_autottl=-2,3-20:tcp_md5".into(),
        "--lua-desync=fakedsplit:ip_autottl=-2,3-20:tcp_md5".into(),
    ]);

    // TLS (tcp/443) — свой профиль на каждую группу.
    for (g, s) in profiles {
        a.extend(["--new".into(), "--filter-tcp=443".into(), "--filter-l7=tls".into(), hl(*g), "--out-range=-d10".into()]);
        for p in &s.pre {
            a.push(format!("--lua-desync={p}"));
        }
        a.push("--payload=tls_client_hello".into());
        for d in &s.desync {
            a.push(format!("--lua-desync={d}"));
        }
    }

    if o.quic {
        a.extend(["--new".into(), "--filter-udp=443".into(), "--filter-l7=quic".into()]);
        a.extend([Group::Youtube, Group::Discord, Group::Other].iter().map(|g| hl(*g)));
        a.extend([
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

    fn paths() -> EnginePaths {
        EnginePaths { dir: "C:/E".into(), lists: "C:/L".into() }
    }

    #[test]
    fn builds_profile_per_group() {
        let c = Catalog::embedded();
        let yt = c.get("wssize-split").unwrap();
        let dc = c.get("split-1-midsld").unwrap();
        let a = build_args(&paths(), &[(Group::Youtube, yt), (Group::Discord, dc)], &BuildOptions::default());
        let joined = a.join(" ");
        // Путь склеивается по правилам ОС: в Windows через «\\», в Linux через «/».
        let yt = path_str(&paths().hostlist(Group::Youtube));
        let dcl = path_str(&paths().hostlist(Group::Discord));
        assert!(joined.contains(&format!("--filter-tcp=443 --filter-l7=tls --hostlist={yt} --out-range=-d10 --lua-desync=wssize:wsize=1:scale=6 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld")), "{joined}");
        assert!(joined.contains(&format!("--hostlist={dcl} --out-range=-d10 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld")), "{joined}");
        // http + 2 tls + quic + voice = 4 разделителя
        assert_eq!(a.iter().filter(|x| *x == "--new").count(), 4);
        assert!(!joined.contains("wf-priority"));
        assert!(joined.contains("tls_google"));
    }

    #[test]
    fn testing_mode_and_no_profiles() {
        let o = BuildOptions { quic: false, discord_voice: false, testing: true };
        let a = build_args(&paths(), &[], &o);
        assert_eq!(a[0], "--wf-priority=2000");
        assert_eq!(a.iter().filter(|x| *x == "--new").count(), 0);
    }
}
