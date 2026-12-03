//! Мелочи: маскировка логов, короткий адрес для журнала.

/// Убирает ANSI-цвета и сокращает UUID (в логах Xray/sing-box бывают id пользователей).
pub fn mask(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x1b && i + 1 < b.len() && b[i + 1] == b'[' {
            let mut j = i + 2;
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == b';') { j += 1; }
            if j < b.len() && b[j] == b'm' { i = j + 1; continue; }
        }
        if is_uuid_at(b, i) {
            out.push_str(&s[i..i + 8]);
            out.push('…');
            i += 36;
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_uuid_at(b: &[u8], i: usize) -> bool {
    if i + 36 > b.len() { return false; }
    if i > 0 && b[i - 1].is_ascii_hexdigit() { return false; }
    for (k, c) in b[i..i + 36].iter().enumerate() {
        let dash = matches!(k, 8 | 13 | 18 | 23);
        if dash { if *c != b'-' { return false; } } else if !c.is_ascii_hexdigit() { return false; }
    }
    true
}

/// Адрес для журнала: хост и путь, длинные токены в пути сокращены.
pub fn safe_url(u: &str) -> String {
    let rest = u.split_once("://").map(|x| x.1).unwrap_or(u);
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let (host, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, String::new()));
    let path: Vec<String> = path.split('/').map(|s| {
        let tok = s.len() >= 8 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') && s.chars().any(|c| c.is_ascii_digit());
        if tok { format!("{}…", &s[..4]) } else { s.to_string() }
    }).collect();
    format!("{host}{}", path.join("/"))
}

/// Флаг-эмодзи в начале названия сервера убираем (для журнала).
pub fn strip_flag(s: &str) -> String {
    let mut it = s.chars().peekable();
    let mut n = 0;
    while let Some(c) = it.peek() { if ('\u{1F1E6}'..='\u{1F1FF}').contains(c) { it.next(); n += 1; } else { break; } }
    if n == 0 { return s.to_string(); }
    it.collect::<String>().trim_start().to_string()
}

#[cfg(test)]
mod t {
    use super::*;
    #[test]
    fn masks() {
        assert_eq!(mask("\x1b[31mid 0123abcd-0000-1111-2222-333344445555 x"), "id 0123abcd… x");
        assert_eq!(safe_url("https://sub.x.xyz/api/sub/AbCd12345678?x=1"), "sub.x.xyz/api/sub/AbCd…");
        assert_eq!(strip_flag("🇩🇪 Германия"), "Германия");
    }
}
