//! Журнал: короткий буфер в памяти (на диск ничего не пишется), повторяющиеся строки ядра схлопываются.
use mikaela_core::util::mask;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

struct Buf { x: Vec<String>, c: Vec<String> }
static BUF: Mutex<Buf> = Mutex::new(Buf { x: Vec::new(), c: Vec::new() });

struct Rl { n: u32, t0: Instant, supp: u32, tag: String }
static RL: Mutex<Option<HashMap<String, Rl>>> = Mutex::new(None);

pub fn log(tag: &str, msg: impl AsRef<str>) {
    let cab = matches!(tag, "sub" | "auth" | "api" | "renew" | "dev" | "bal" | "update" | "discord");
    let line = mask(&format!("[{tag}] {}", msg.as_ref()));
    let mut b = BUF.lock().unwrap();
    let v = if cab { &mut b.c } else { &mut b.x };
    v.push(line);
    if v.len() > 200 { let n = v.len() - 200; v.drain(..n); }
}

fn norm_key(tag: &str, msg: &str) -> String {
    let mut k = String::with_capacity(msg.len() + tag.len());
    k.push_str(tag);
    let mut digits = false;
    for c in msg.chars() {
        if c.is_ascii_digit() { if !digits { k.push('#'); } digits = true; } else { digits = false; k.push(c); }
    }
    k
}

/// Вывод Xray/sing-box: шум убираем, одинаковые строки за 5 секунд схлопываем.
pub fn core_line(tag: &str, msg: &str) {
    let l = msg.to_lowercase();
    if l.contains("found process path") || l.contains("connection upload finished") || l.contains("connection download finished")
        || l.contains("connection upload closed") || l.contains("connection download closed") { return; }
    if ["fatal", "error", "panic", "failed to start", "warn"].iter().any(|w| l.contains(w)) { return log(tag, msg); }
    let key = norm_key(tag, msg);
    let now = Instant::now();
    let mut g = RL.lock().unwrap();
    let m = g.get_or_insert_with(HashMap::new);
    let e = m.entry(key).or_insert(Rl { n: 0, t0: now, supp: 0, tag: tag.into() });
    if now.duration_since(e.t0).as_secs() >= 5 {
        if e.supp > 0 { log(&e.tag.clone(), format!("  … ещё ×{} таких же строк", e.supp)); }
        *e = Rl { n: 0, t0: now, supp: 0, tag: tag.into() };
    }
    e.n += 1;
    if e.n <= 3 { drop(g); log(tag, msg); } else { e.supp += 1; }
    let mut g = RL.lock().unwrap();
    if let Some(m) = g.as_mut() { if m.len() > 3000 { m.clear(); } }
}

pub fn text() -> String {
    let b = BUF.lock().unwrap();
    let all: Vec<String> = b.x.iter().cloned().chain(b.c.iter().map(|l| format!("[кабинет] {l}"))).collect();
    let n = all.len().saturating_sub(400);
    all[n..].join("\n")
}

pub fn clear() {
    let mut b = BUF.lock().unwrap();
    b.x.clear();
    b.c.clear();
}
