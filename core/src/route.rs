//! Правила маршрутизации: приложение или домен → напрямую (мимо VPN) или на выбранные серверы.
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform { Windows, Linux, Android }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Rule {
    /// "app" или "domain"
    pub kind: String,
    /// имя программы (chrome.exe / firefox), пакет Android или домен («example.com», «.ru»)
    pub value: String,
    /// "direct" или "server"
    #[serde(default = "direct")]
    pub action: String,
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}
fn direct() -> String { "direct".into() }

/// Домен в Punycode (для sing-box/Xray), без ведущей точки.
pub fn to_ascii(v: &str) -> String {
    idna::domain_to_ascii(v).unwrap_or_else(|_| v.to_string())
}
pub fn domain_suffix(v: &str) -> String { to_ascii(v.trim_start_matches('.')) }

/// «https://Example.com/x» → «example.com», «*.ru» / «.рф» → зона. Пустая строка — значение неверное.
pub fn norm_domain(s: &str) -> String {
    let mut v = s.trim().to_lowercase();
    if let Some(i) = v.find("://") { if v[..i].chars().all(|c| c.is_ascii_alphabetic()) { v = v[i + 3..].to_string(); } }
    let v = v.split(['/', ':', '?', '#']).next().unwrap_or("").trim_start_matches('*').to_string();
    let zone = v.starts_with('.');
    let v = v.trim_matches('.').to_string();
    if v.is_empty() { return String::new(); }
    let a = match idna::domain_to_ascii(&v) { Ok(a) => a, Err(_) => return String::new() };
    let ok = !a.is_empty() && a.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && a.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        && a.chars().last().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false);
    if !ok || (!zone && !a.contains('.')) { return String::new(); }
    format!("{}{}", if zone { "." } else { "" }, v)
}

/// Имя приложения для правила: Windows — «chrome.exe», Linux — имя процесса, Android — пакет.
pub fn norm_app(v: &str, p: Platform) -> String {
    let v = v.trim();
    match p {
        Platform::Windows => {
            let b = v.rsplit(['\\', '/']).next().unwrap_or("").trim();
            let bad = b.chars().any(|c| ":*?\"<>|".contains(c));
            if !bad && b.to_lowercase().ends_with(".exe") && b.len() > 4 { b.to_string() } else { String::new() }
        }
        Platform::Linux => {
            let b = v.rsplit('/').next().unwrap_or("").trim();
            if !b.is_empty() && b.len() <= 64 && !b.chars().any(|c| c.is_control()) { b.to_string() } else { String::new() }
        }
        Platform::Android => {
            let ok = v.split('.').count() >= 2 && v.split('.').all(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
            if ok { v.to_string() } else { String::new() }
        }
    }
}

/// Проверка и очистка списка: неверные значения выбрасываются, дубликаты убираются.
pub fn normalize(rules: &[Rule], p: Platform) -> Vec<Rule> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for r in rules {
        let kind = if r.kind == "app" { "app" } else { "domain" };
        let value = if kind == "app" { norm_app(&r.value, p) } else { norm_domain(&r.value) };
        if value.is_empty() { continue; }
        if !seen.insert(format!("{kind}|{}", value.to_lowercase())) { continue; }
        let mut servers = Vec::new();
        if r.action == "server" { for s in &r.servers { if !s.is_empty() && !servers.contains(s) { servers.push(s.clone()); } } }
        out.push(Rule {
            kind: kind.into(), value, action: if servers.is_empty() { "direct".into() } else { "server".into() }, servers,
            path: if kind == "app" { r.path.as_ref().map(|x| x.chars().take(260).collect()) } else { None },
        });
    }
    out
}

#[cfg(test)]
mod t {
    use super::*;
    #[test]
    fn domains() {
        assert_eq!(norm_domain("https://Example.com/path"), "example.com");
        assert_eq!(norm_domain("*.ru"), ".ru");
        assert_eq!(norm_domain(".рф"), ".рф");
        assert_eq!(norm_domain("localhost"), "");
        assert_eq!(norm_domain("bad_domain!.com"), "");
        assert_eq!(domain_suffix(".рф"), "xn--p1ai");
    }
    #[test]
    fn apps() {
        assert_eq!(norm_app("C:\\Program Files\\Chrome\\chrome.exe", Platform::Windows), "chrome.exe");
        assert_eq!(norm_app("firefox", Platform::Windows), "");
        assert_eq!(norm_app("/usr/bin/firefox", Platform::Linux), "firefox");
        assert_eq!(norm_app("org.telegram.messenger", Platform::Android), "org.telegram.messenger");
        assert_eq!(norm_app("telegram", Platform::Android), "");
    }
    #[test]
    fn norm() {
        let r = |k: &str, v: &str, a: &str, s: &[&str]| Rule { kind: k.into(), value: v.into(), action: a.into(), servers: s.iter().map(|x| x.to_string()).collect(), path: None };
        let n = normalize(&[r("domain", "YouTube.com", "server", &[]), r("domain", "youtube.com", "direct", &[]), r("app", "a.exe", "server", &["X", "X"])], Platform::Windows);
        assert_eq!(n.len(), 2);
        assert_eq!(n[0].action, "direct");
        assert_eq!(n[1].servers, vec!["X"]);
    }
}
