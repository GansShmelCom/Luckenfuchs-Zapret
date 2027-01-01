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

    pub fn domains(self) -> &'static [&'static str] {
        match self {
            Group::Youtube => YOUTUBE,
            Group::Discord => DISCORD,
            Group::Telegram => TELEGRAM,
            Group::Other => OTHER,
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

pub const OTHER: &[&str] = &[
    "rutracker.org", "rutracker.cc", "x.com", "twitter.com", "t.co", "twimg.com", "instagram.com",
    "cdninstagram.com", "threads.com", "threads.net", "facebook.com", "fb.com", "fbcdn.net",
    "whatsapp.com", "whatsapp.net", "signal.org", "linkedin.com", "licdn.com", "wikipedia.org",
    "wikimedia.org",
];

/// Список доменов группы. `extra` — дополнительные домены: пользователя для группы
/// «Сайты», запасного маршрута Cloudflare для группы «Telegram».
pub fn compose(group: Group, extra: &[String]) -> String {
    let mut out: Vec<String> = group.domains().iter().map(|d| d.to_string()).collect();
    if matches!(group, Group::Other | Group::Telegram) {
        for raw in extra {
            if let Some(d) = normalize(raw) {
                if !out.contains(&d) {
                    out.push(d);
                }
            }
        }
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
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
        assert!(compose(Group::Other, &["kinopoisk.ru".into()]).contains("\nkinopoisk.ru\n"));
        assert!(!compose(Group::Youtube, &["kinopoisk.ru".into()]).contains("kinopoisk"));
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
