//! Сборка командной строки winws2.
//!
//! Структура повторяет preset2_example.cmd из bol-van/zapret-win-bundle,
//! но TLS-профилей несколько: по одному на группу (YouTube, Discord,
//! Telegram, сайты), у каждого свой список доменов и своя стратегия.
//! Профили разделяются `--new`; соединение попадает в первый подходящий.

use crate::catalog::{Strategy, FILE_BLOBS};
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
    /// Сайты, которые пользователь велел не трогать.
    pub fn exclude(&self) -> PathBuf {
        self.lists.join("exclude.txt")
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
    /// Отдельный профиль для googlevideo.com: уменьшенное окно TCP (режим YouTube WS
    /// из Flowseal 2.0). Оживляет зависающие видео ценой скорости. При подборе выключен.
    pub youtube_ws: bool,
    /// Режим проверки: высокий приоритет WinDivert, чтобы не мешал чужой winws.
    pub testing: bool,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self { quic: true, discord_voice: true, youtube_ws: false, testing: false }
    }
}

/// Порты, на которых Discord держит голосовые серверы discord.media (кроме 443).
const DISCORD_TCP: &str = "2053,2083,2087,2096,8443";

pub fn build_args(paths: &EnginePaths, profiles: &[(Group, &Strategy)], o: &BuildOptions) -> Vec<String> {
    let hl = |g: Group| format!("--hostlist={}", path_str(&paths.hostlist(g)));
    let ex = format!("--hostlist-exclude={}", path_str(&paths.exclude()));
    let mut a: Vec<String> = Vec::new();

    if o.testing {
        a.push("--wf-priority=2000".into());
    }
    let discord = profiles.iter().any(|(g, _)| *g == Group::Discord);
    let ws = o.youtube_ws && !o.testing;
    a.push(if discord { format!("--wf-tcp-out=80,443,{DISCORD_TCP}") } else { "--wf-tcp-out=80,443".into() });
    if ws {
        a.extend(["--wf-tcp-empty=1".into(), "--ipcache-hostname=1".into()]);
    }
    if o.quic || discord {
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
    if ws {
        a.push(format!("--lua-init=@{}", paths.p("lua/wssize-retry.lua")));
    }
    for (name, file) in FILE_BLOBS {
        if profiles.iter().any(|(_, s)| s.blobs().any(|b| b == *name)) {
            a.push(format!("--blob={name}:@{}", paths.p(file)));
        }
    }
    if o.quic {
        a.push(format!("--blob=quic_google:@{}", paths.p("files/quic_initial_www_google_com.bin")));
    }

    // HTTP (tcp/80) — для всех групп одна проверенная стратегия.
    a.extend(["--filter-tcp=80".into(), "--filter-l7=http".into(), ex.clone()]);
    a.extend(Group::ALL.iter().map(|g| hl(*g)));
    a.extend([
        "--out-range=-d10".into(),
        "--payload=http_req".into(),
        "--lua-desync=fake:blob=fake_default_http:ip_autottl=-2,3-20:tcp_md5".into(),
        "--lua-desync=fakedsplit:ip_autottl=-2,3-20:tcp_md5".into(),
    ]);

    // Раньше профиля YouTube: соединение попадает в первый подходящий.
    if ws {
        a.extend([
            "--new".into(),
            "--filter-tcp=443".into(),
            ex.clone(),
            "--hostlist-domains=googlevideo.com".into(),
            "--payload=all".into(),
            "--lua-desync=wssize_first_retry".into(),
            "--lua-desync=wssize_fixer:wsize=1:scale=1".into(),
            "--payload=tls_client_hello".into(),
            "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero".into(),
        ]);
    }

    // TLS (tcp/443) — свой профиль на каждую группу.
    for (g, s) in profiles {
        let ports = if *g == Group::Discord { format!("--filter-tcp=443,{DISCORD_TCP}") } else { "--filter-tcp=443".into() };
        a.extend(["--new".into(), ports, "--filter-l7=tls".into(), ex.clone(), hl(*g), "--out-range=-d10".into()]);
        for p in &s.pre {
            a.push(format!("--lua-desync={p}"));
        }
        a.push("--payload=tls_client_hello".into());
        for d in &s.desync {
            a.push(format!("--lua-desync={d}"));
        }
    }

    // Discord: QUIC не маскируем, а отбрасываем. Если рукопожатие QUIC пройдёт, а данные
    // потом замрут, программа ждёт ответа и на TCP не переходит. Без ответа на первый
    // пакет она сразу идёт по TCP, где работает подобранная и проверенная стратегия.
    if discord {
        a.extend([
            "--new".into(),
            "--filter-udp=443".into(),
            "--filter-l7=quic".into(),
            ex.clone(),
            hl(Group::Discord),
            "--payload=quic_initial".into(),
            "--lua-desync=drop".into(),
        ]);
    }
    if o.quic {
        a.extend(["--new".into(), "--filter-udp=443".into(), "--filter-l7=quic".into(), ex.clone()]);
        a.extend([Group::Youtube, Group::Other].iter().map(|g| hl(*g)));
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
        let (ex, yt) = (path_str(&paths().exclude()), path_str(&paths().hostlist(Group::Youtube)));
        let dcl = path_str(&paths().hostlist(Group::Discord));
        assert!(joined.contains(&format!("--filter-tcp=443 --filter-l7=tls --hostlist-exclude={ex} --hostlist={yt} --out-range=-d10 --lua-desync=wssize:wsize=1:scale=6 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld")), "{joined}");
        assert!(joined.contains(&format!("--hostlist={dcl} --out-range=-d10 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld")), "{joined}");
        assert!(joined.contains("--wf-tcp-out=80,443,2053") && joined.contains("--filter-tcp=443,2053"));
        assert!(!joined.contains("--blob=fs_"), "лишние заготовки не загружаются");
        // http + 2 tls + quic Discord + quic + voice = 5 разделителей
        assert_eq!(a.iter().filter(|x| *x == "--new").count(), 5);
        let drop = a.iter().position(|x| x == "--lua-desync=drop").unwrap();
        assert!(a[drop - 2].contains("discord.txt"), "QUIC отбрасывается только для Discord");
        assert!(!joined.contains("wf-priority"));
        assert!(joined.contains("tls_google"));
    }

    #[test]
    fn file_blobs_and_video_mode() {
        let c = Catalog::embedded();
        let s = c.get("fs-main-web").unwrap();
        let o = BuildOptions { youtube_ws: true, ..Default::default() };
        let a = build_args(&paths(), &[(Group::Youtube, s)], &o);
        assert_eq!(a.iter().filter(|x| x.starts_with("--blob=fs_")).count(), 1, "{a:?}");
        assert!(a.iter().any(|x| x.starts_with("--blob=fs_4pda:@")));
        let ws = a.iter().position(|x| x == "--hostlist-domains=googlevideo.com").unwrap();
        let yt = a.iter().rposition(|x| x.contains("youtube.txt") && !x.contains("blob")).unwrap();
        assert!(ws < yt, "профиль видео должен стоять раньше профиля YouTube");
        assert!(a.iter().any(|x| x == "--wf-tcp-out=80,443"));
    }

    /// Печатает все варианты командной строки для проверки парсером zapret2 (tests/dry_run.sh).
    #[test]
    #[ignore]
    fn dump_all_command_lines() {
        let dir = std::env::var("ENGINE_DIR").unwrap();
        let p = EnginePaths { dir: dir.into(), lists: std::env::var("LISTS_DIR").unwrap().into() };
        for g in Group::ALL {
            std::fs::write(p.hostlist(g), crate::lists::compose(g.domains().iter().copied())).unwrap();
        }
        std::fs::write(p.exclude(), crate::lists::compose([])).unwrap();
        let c = Catalog::embedded();
        let mut all = crate::generator::seeds();
        all.extend(crate::generator::expand(&["md5", "seq", "ts", "badsum", "ttl"]));
        all.extend(c.strategies.clone());
        all.extend(c.proven.iter().map(|p| p.strategy.clone()));
        for s in &all {
            let pr: Vec<(Group, &Strategy)> = Group::ALL.iter().map(|g| (*g, s)).collect();
            for ws in [false, true] {
                let o = BuildOptions { youtube_ws: ws, ..Default::default() };
                println!("CMD\t{}\t{}", s.id, build_args(&p, &pr, &o).join("\t"));
            }
        }
    }

    #[test]
    fn testing_mode_and_no_profiles() {
        let o = BuildOptions { quic: false, discord_voice: false, youtube_ws: true, testing: true };
        let a = build_args(&paths(), &[], &o);
        assert_eq!(a[0], "--wf-priority=2000");
        assert!(!a.join(" ").contains("wssize"), "при подборе режим видео не должен искажать оценку");
        assert_eq!(a.iter().filter(|x| *x == "--new").count(), 0);
    }
}
