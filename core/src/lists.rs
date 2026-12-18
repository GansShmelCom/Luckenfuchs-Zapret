//! Список доменов, к которым применяется обход.
//! Обход включается только для них, остальной трафик (банки, госуслуги, игры)
//! идёт как обычно и не ломается.

pub const YOUTUBE: &[&str] = &[
    "youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com", "ytimg.com",
    "yt3.ggpht.com", "yt4.ggpht.com", "ggpht.com", "youtubei.googleapis.com",
    "youtubeembeddedplayer.googleapis.com", "jnn-pa.googleapis.com", "ytimg.l.google.com",
    "youtube-ui.l.google.com", "yt-video-upload.l.google.com", "wide-youtube.l.google.com",
];

pub const DISCORD: &[&str] = &[
    "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
    "discordcdn.com", "discord.dev", "discord.new", "discord.gift", "discord.co",
    "discordstatus.com", "dis.gd", "discord-attachments-uploads-prd.storage.googleapis.com",
];

pub const OTHER: &[&str] = &["rutracker.org", "rutracker.cc", "x.com", "twimg.com", "instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net"];

/// Собирает итоговый файл: встроенные группы + домены пользователя.
/// Домены пользователя проходят нормализацию, мусорные строки отбрасываются.
pub fn compose(custom: &[String]) -> String {
    let mut out: Vec<String> = Vec::new();
    for d in YOUTUBE.iter().chain(DISCORD).chain(OTHER) {
        out.push((*d).to_string());
    }
    for raw in custom {
        if let Some(d) = normalize(raw) {
            if !out.contains(&d) {
                out.push(d);
            }
        }
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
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
        assert!(compose(&["kinopoisk.ru".into()]).contains("\nkinopoisk.ru\n"));
    }
}
