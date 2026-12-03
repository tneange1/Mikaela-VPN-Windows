//! Discord Rich Presence: статус «Mikaela VPN» в профиле Discord (IPC: Windows — named pipe, Linux — unix-сокет).
use crate::log::log;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const CLIENT_ID: &str = "1571137403509543012";
static ON: AtomicBool = AtomicBool::new(false);
static READY: AtomicBool = AtomicBool::new(false);
static TX: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>> = Mutex::new(None);
static STARTED: AtomicBool = AtomicBool::new(false);

fn frame(op: i32, v: &Value) -> Vec<u8> {
    let b = serde_json::to_vec(v).unwrap();
    let mut f = Vec::with_capacity(8 + b.len());
    f.extend_from_slice(&op.to_le_bytes());
    f.extend_from_slice(&(b.len() as i32).to_le_bytes());
    f.extend_from_slice(&b);
    f
}

fn activity() -> Value {
    if !ON.load(Ordering::SeqCst) { return Value::Null; }
    let on = crate::engine::running();
    let mut a = json!({
        "details": "Быстрый и стабильный VPN", "state": if on { "Защита включена" } else { "Ожидает подключения" },
        "assets": {"large_image": "logo", "large_text": "Mikaela VPN"},
        "buttons": [{"label": "Telegram-бот", "url": "https://t.me/vpnmikaelabot"}, {"label": "Личный кабинет", "url": "https://cabinet.mikaelavpn.xyz"}]
    });
    let since = *crate::engine::SINCE.lock().unwrap();
    if on { a["timestamps"] = json!({"start": if since > 0 { since } else { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 }}); }
    a
}

pub fn update() {
    if !READY.load(Ordering::SeqCst) { return; }
    let msg = frame(1, &json!({"cmd": "SET_ACTIVITY", "args": {"pid": std::process::id(), "activity": activity()}, "nonce": uuid::Uuid::new_v4().to_string()}));
    if let Some(tx) = TX.lock().unwrap().as_ref() { let _ = tx.send(msg); }
}

pub fn set(en: bool) {
    ON.store(en, Ordering::SeqCst);
    if en && !STARTED.swap(true, Ordering::SeqCst) { tauri::async_runtime::spawn(run()); }
    update();
}
pub fn info() -> Value { json!({"configured": true, "connected": READY.load(Ordering::SeqCst)}) }

#[cfg(windows)]
async fn open(i: u32) -> Option<tokio::net::windows::named_pipe::NamedPipeClient> {
    tokio::net::windows::named_pipe::ClientOptions::new().open(format!(r"\\?\pipe\discord-ipc-{i}")).ok()
}
#[cfg(unix)]
async fn open(i: u32) -> Option<tokio::net::UnixStream> {
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    for k in ["XDG_RUNTIME_DIR", "TMPDIR", "TMP", "TEMP"] { if let Ok(v) = std::env::var(k) { dirs.push(v.into()); } }
    dirs.push("/tmp".into());
    let extra: Vec<std::path::PathBuf> = dirs.iter().flat_map(|d| [d.join("app/com.discordapp.Discord"), d.join("snap.discord")]).collect();
    for d in dirs.iter().chain(extra.iter()) {
        if let Ok(s) = tokio::net::UnixStream::connect(d.join(format!("discord-ipc-{i}"))).await { return Some(s); }
    }
    None
}

async fn run() {
    loop {
        while !ON.load(Ordering::SeqCst) { tokio::time::sleep(std::time::Duration::from_secs(2)).await; }
        let mut conn = None;
        for i in 0..10 { if let Some(c) = open(i).await { conn = Some(c); break; } }
        let Some(c) = conn else { tokio::time::sleep(std::time::Duration::from_secs(30)).await; continue };
        let (mut rd, mut wr) = tokio::io::split(c);
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        *TX.lock().unwrap() = Some(tx.clone());
        let _ = wr.write_all(&frame(0, &json!({"v": 1, "client_id": CLIENT_ID}))).await;
        let w = tauri::async_runtime::spawn(async move { while let Some(m) = rx.recv().await { if wr.write_all(&m).await.is_err() { break; } } });
        let mut hdr = [0u8; 8];
        while rd.read_exact(&mut hdr).await.is_ok() {
            let op = i32::from_le_bytes(hdr[..4].try_into().unwrap());
            let len = i32::from_le_bytes(hdr[4..].try_into().unwrap()).max(0) as usize;
            let mut b = vec![0u8; len];
            if rd.read_exact(&mut b).await.is_err() { break; }
            let msg: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            if op == 3 { let _ = tx.send(frame(4, &msg)); }
            if op == 2 { log("discord", format!("Discord закрыл соединение: {}", msg.get("message").unwrap_or(&Value::Null))); break; }
            if msg.get("evt") == Some(&json!("READY")) { READY.store(true, Ordering::SeqCst); log("discord", "подключено"); update(); }
            if msg.get("evt") == Some(&json!("ERROR")) { log("discord", format!("ошибка: {}", msg.get("data").unwrap_or(&Value::Null))); }
        }
        READY.store(false, Ordering::SeqCst);
        *TX.lock().unwrap() = None;
        w.abort();
        tokio::time::sleep(std::time::Duration::from_secs(15)).await;
    }
}
