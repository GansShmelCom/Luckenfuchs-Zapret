//! Группы сервисов и списки доменов, к которым применяется обход.
//!
//! Обход включается только для этих доменов, остальной трафик (банки,
//! госуслуги, игры) идёт как обычно. Для каждой группы подбирается своя
//! стратегия: YouTube живёт на серверах Google, Discord — на Cloudflare,
//! и ТСПУ провайдера часто ведёт себя с ними по-разному.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Group {
    Youtube,
    Discord,
    Telegram,
    Other,
}

impl Group {
    pub const ALL: [Group; 4] = [Group::Youtube, Group::Discord, Group::Telegram, Group::Other];

    pub fn id(self) -> &'static str {
        match self {
            Group::Youtube => "youtube",
            Group::Discord => "discord",
            Group::Telegram => "telegram",
            Group::Other => "other",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Group::Youtube => "YouTube",
            Group::Discord => "Discord",
            Group::Telegram => "Telegram",
            Group::Other => "Сайты",
        }
    }

    pub fn parse(s: &str) -> Option<Group> {
        Group::ALL.into_iter().find(|g| g.id() == s)
    }

    /// Домены группы. У «Сайтов» своих нет: они собираются из включённых сервисов.
    pub fn domains(self) -> &'static [&'static str] {
        match self {
            Group::Youtube => YOUTUBE,
            Group::Discord => DISCORD,
            Group::Telegram => TELEGRAM,
            Group::Other => &[],
        }
    }

    /// Имя файла списка доменов группы.
    pub fn list_file(self) -> String {
        format!("{}.txt", self.id())
    }
}

pub const YOUTUBE: &[&str] = &[
    "youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com", "ytimg.com",
    "yt3.ggpht.com", "yt4.ggpht.com", "ggpht.com", "youtubei.googleapis.com",
    "youtubeembeddedplayer.googleapis.com", "jnn-pa.googleapis.com", "ytimg.l.google.com",
    "youtube-ui.l.google.com", "yt-video-upload.l.google.com", "wide-youtube.l.google.com",
];

pub const DISCORD: &[&str] = &[
    "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
    "discordcdn.com", "discord.dev", "discord.new", "discord.gift", "discord.co",
    "discordstatus.com", "dis.gd", "discordsays.com", "discord-activities.com",
    "discord-attachments-uploads-prd.storage.googleapis.com",
];

/// Веб-адреса Telegram: сайт, Telegram Web и WebSocket-входы kwsN.web.telegram.org,
/// через которые работает встроенный прокси для Telegram Desktop.
pub const TELEGRAM: &[&str] = &[
    "telegram.org", "t.me", "telegram.me", "telegra.ph", "telesco.pe", "tdesktop.com",
    "cdn-telegram.org",
];

/// Сервис, который пользователь включает и выключает одним переключателем.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Service {
    pub id: &'static str,
    pub title: &'static str,
    pub note: &'static str,
    pub group: Group,
    pub domains: &'static [&'static str],
    /// Включён, пока пользователь не решил иначе.
    pub default_on: bool,
}

const fn svc(id: &'static str, title: &'static str, note: &'static str, group: Group, default_on: bool, domains: &'static [&'static str]) -> Service {
    Service { id, title, note, group, domains, default_on }
}

pub const SERVICES: &[Service] = &[
    svc("youtube", "YouTube", "Сайт и видео", Group::Youtube, true, YOUTUBE),
    svc("discord", "Discord", "Чат, голос и обновления", Group::Discord, true, DISCORD),
    svc("telegram", "Telegram Web", "Версия для браузера", Group::Telegram, true, TELEGRAM),
    svc("instagram", "Instagram и Threads", "", Group::Other, true, &["instagram.com", "cdninstagram.com", "threads.com", "threads.net"]),
    svc("facebook", "Facebook", "", Group::Other, true, &["facebook.com", "fb.com", "fbcdn.net", "facebook.net", "messenger.com"]),
    svc("whatsapp", "WhatsApp", "Сайт и программа, без звонков", Group::Other, true, &["whatsapp.com", "whatsapp.net"]),
    svc("x", "X (Twitter)", "", Group::Other, true, &["x.com", "twitter.com", "t.co", "twimg.com"]),
    svc("signal", "Signal", "", Group::Other, true, &["signal.org"]),
    svc("linkedin", "LinkedIn", "", Group::Other, true, &["linkedin.com", "licdn.com"]),
    svc("rutracker", "RuTracker", "", Group::Other, true, &["rutracker.org", "rutracker.cc"]),
    svc("wikipedia", "Википедия", "", Group::Other, true, &["wikipedia.org", "wikimedia.org"]),
    svc("roblox", "Roblox", "Сайт и вход в игру", Group::Other, false, &["roblox.com", "rbxcdn.com"]),
    svc("snapchat", "Snapchat", "", Group::Other, false, &["snapchat.com", "snap.com", "sc-cdn.net"]),
    svc("viber", "Viber", "Без звонков", Group::Other, false, &["viber.com"]),
    svc("soundcloud", "SoundCloud", "", Group::Other, false, &["soundcloud.com", "sndcdn.com"]),
    svc("twitch", "Twitch", "", Group::Other, false, &["twitch.tv", "ttvnw.net", "jtvnw.net"]),
    svc("patreon", "Patreon", "", Group::Other, false, &["patreon.com", "patreonusercontent.com"]),
    svc("github", "GitHub", "Сайт и загрузка файлов", Group::Other, false, &["github.com", "githubusercontent.com", "githubassets.com"]),
    svc("proton", "Proton", "Почта", Group::Other, false, &["proton.me", "protonmail.com"]),
    svc("speedtest", "Speedtest", "", Group::Other, false, &["speedtest.net", "ookla.com"]),
];

/// Заглушка для пустого списка: пустой файл движок понял бы как «все сайты подряд».
const NOTHING: &str = "nothing.invalid";

/// Текст файла списка из доменов: без повторов и никогда не пустой.
pub fn compose<'a>(domains: impl IntoIterator<Item = &'a str>) -> String {
    let mut out: Vec<String> = Vec::new();
    for d in domains.into_iter().filter_map(normalize) {
        if !out.contains(&d) {
            out.push(d);
        }
    }
    if out.is_empty() {
        out.push(NOTHING.into());
    }
    out.join("\n") + "\n"
}

/// Совпадает ли хост с доменом из списка или его поддоменом.
pub fn covers(list: &[String], host: &str) -> bool {
    list.iter().any(|d| host == d || host.strip_suffix(d.as_str()).is_some_and(|p| p.ends_with('.')))
}

/// Входит ли хост в список группы (совпадение домена или поддомена).
pub fn group_contains(group: Group, host: &str) -> bool {
    group.domains().iter().any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

/// "https://www.Example.com/path" -> "www.example.com". None, если это не домен.
pub fn normalize(raw: &str) -> Option<String> {
    let mut d = raw.trim().to_ascii_lowercase();
    if d.is_empty() || d.starts_with('#') {
        return None;
    }
    if let Some(p) = d.find("://") {
        d = d[p + 3..].to_string();
    }
    if let Some(p) = d.find(['/', '?', ':']) {
        d.truncate(p);
    }
    let d = d.trim_matches('.').to_string();
    let ok = d.contains('.')
        && d.len() <= 253
        && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    ok.then_some(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalizes() {
        assert_eq!(normalize(" https://WWW.Example.com/a?b ").as_deref(), Some("www.example.com"));
        assert_eq!(normalize("example.com:443").as_deref(), Some("example.com"));
        assert_eq!(normalize("not a domain"), None);
        assert_eq!(normalize("# comment"), None);
        assert_eq!(compose(["a.ru", "https://A.ru/x", "b.ru"]), "a.ru\nb.ru\n");
        assert_eq!(compose([]), "nothing.invalid\n", "пустой список не должен означать «всё»");
        let l = vec!["example.com".to_string()];
        assert!(covers(&l, "www.example.com") && covers(&l, "example.com") && !covers(&l, "badexample.com"));
    }

    #[test]
    fn services_are_valid() {
        let mut seen = std::collections::HashSet::new();
        for s in SERVICES {
            assert!(seen.insert(s.id));
            for d in s.domains {
                assert_eq!(normalize(d).as_deref(), Some(*d));
                assert!(seen.insert(d), "домен {d} указан дважды");
            }
        }
    }

    #[test]
    fn groups_roundtrip() {
        for g in Group::ALL {
            assert_eq!(Group::parse(g.id()), Some(g));
        }
        assert!(group_contains(Group::Telegram, "kws2.web.telegram.org"));
        assert!(!group_contains(Group::Telegram, "notelegram.org"));
    }
}
