//! Обновления из GitHub Releases по каналам: stable — обычные релизы, ptb/dev — пререлизы vX.Y.Z-ptb.N / vX.Y.Z-dev.N.
//! Windows: скачивает установщик и ставит его тихо. Linux: AppImage заменяется сам; .deb/.rpm/Arch — через окно пароля.
use crate::log::log;
use crate::store;
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

pub const REPO: &str = "tneange1/Mikaela-VPN-Windows";
pub const CHANNELS: [&str; 3] = ["stable", "ptb", "dev"];

pub fn version() -> String { format!("{}{}", env!("CARGO_PKG_VERSION"), option_env!("MIKAELA_SUFFIX").unwrap_or("")) }
pub fn channel() -> String {
    let c = store::settings().get("channel").and_then(Value::as_str).unwrap_or("").to_string();
    if CHANNELS.contains(&c.as_str()) { c } else { "stable".into() }
}

static UPD: Mutex<Value> = Mutex::new(Value::Null);
static FILE: Mutex<Option<PathBuf>> = Mutex::new(None);
static BUSY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn set(v: Value) { *UPD.lock().unwrap() = v; }
fn state() -> Value {
    let u = UPD.lock().unwrap().clone();
    if u.is_null() { json!({"state": "idle", "version": "", "percent": 0, "error": ""}) } else { u }
}
pub fn info() -> Value {
    let mut s = state();
    s["current"] = json!(version());
    s["enabled"] = json!(true);
    s["channel"] = json!(channel());
    s
}

/// Какой файл релиза нужен этой установке.
fn asset_name() -> Option<&'static str> {
    if cfg!(windows) { return Some("Mikaela-VPN.exe"); }
    if std::env::var("APPIMAGE").is_ok() { return Some("Mikaela-VPN.AppImage"); }
    match pkg_kind()? { "deb" => Some("Mikaela-VPN.deb"), "rpm" => Some("Mikaela-VPN.rpm"), "arch" => Some("Mikaela-VPN.pkg.tar.zst"), _ => None }
}
fn pkg_kind() -> Option<&'static str> {
    if cfg!(windows) { return None; }
    let exe = std::env::current_exe().ok()?;
    let ok = |c: &str, a: &[&str]| std::process::Command::new(c).args(a).arg(&exe).output().map(|o| o.status.success()).unwrap_or(false);
    if ok("pacman", &["-Qo"]) { Some("arch") } else if ok("dpkg", &["-S"]) { Some("deb") } else if ok("rpm", &["-qf"]) { Some("rpm") } else { None }
}

async fn latest(ch: &str) -> Result<Option<(String, Value)>, String> {
    let c = crate::api::http();
    let get = |u: String| c.get(u).header("User-Agent", "MikaelaVPN-updater").header("Accept", "application/vnd.github+json").timeout(Duration::from_secs(15)).send();
    if ch == "stable" {
        let r = get(format!("https://api.github.com/repos/{REPO}/releases/latest")).await.map_err(|e| e.to_string())?;
        if r.status().as_u16() == 404 { return Ok(None); }
        let j: Value = r.json().await.map_err(|e| e.to_string())?;
        let tag = j["tag_name"].as_str().unwrap_or("").trim_start_matches('v').to_string();
        return Ok(Some((tag, j)));
    }
    let r = get(format!("https://api.github.com/repos/{REPO}/releases?per_page=30")).await.map_err(|e| e.to_string())?;
    let a: Value = r.json().await.map_err(|e| e.to_string())?;
    let mark = format!("-{ch}.");
    let rel = a.as_array().into_iter().flatten().find(|x| x["prerelease"] == true && x["draft"] != true && x["tag_name"].as_str().map(|t| t.contains(&mark)).unwrap_or(false));
    Ok(rel.map(|x| (x["tag_name"].as_str().unwrap_or("").trim_start_matches('v').to_string(), x.clone())))
}

pub async fn check() {
    let Ok(_g) = BUSY.try_lock() else { return };
    if state()["state"] == "ready" { return; }
    let ch = channel();
    let Some(name) = asset_name() else { set(json!({"state": "off", "version": "", "percent": 0, "error": ""})); return; };
    set(json!({"state": "checking", "version": "", "percent": 0, "error": ""}));
    let rel = match latest(&ch).await {
        Ok(Some(r)) => r,
        Ok(None) => { set(json!({"state": "latest", "version": "", "percent": 0, "error": ""})); return; }
        Err(e) => { log("update", format!("проверка: {e}")); set(json!({"state": "error", "version": "", "percent": 0, "error": e.chars().take(200).collect::<String>()})); return; }
    };
    let (ver, j) = rel;
    // смена канала разрешает и «понижение» версии (как раньше)
    if ver.is_empty() || ver == version() { set(json!({"state": "latest", "version": ver, "percent": 0, "error": ""})); return; }
    let Some(a) = j["assets"].as_array().into_iter().flatten().find(|a| a["name"] == name) else {
        set(json!({"state": "latest", "version": ver, "percent": 0, "error": ""})); return;
    };
    let url = a["browser_download_url"].as_str().unwrap_or("").to_string();
    let size = a["size"].as_u64().unwrap_or(0);
    log("update", format!("доступна {ver} ({ch}), скачиваю {name}"));
    set(json!({"state": "downloading", "version": ver, "percent": 0, "error": ""}));
    let dst = store::file(&format!("update-{name}"));
    match download(&url, &dst, size, &ver).await {
        Ok(()) => { *FILE.lock().unwrap() = Some(dst); set(json!({"state": "ready", "version": ver, "percent": 100, "error": ""})); log("update", format!("{ver} готова к установке")); }
        Err(e) => { log("update", format!("скачивание: {e}")); set(json!({"state": "error", "version": ver, "percent": 0, "error": e})); }
    }
}

async fn download(url: &str, dst: &PathBuf, size: u64, ver: &str) -> Result<(), String> {
    let r = crate::api::http().get(url).header("User-Agent", "MikaelaVPN-updater").send().await.map_err(|e| e.to_string())?;
    if !r.status().is_success() { return Err(format!("HTTP {}", r.status().as_u16())); }
    let total = r.content_length().unwrap_or(size).max(1);
    let mut f = tokio::fs::File::create(dst).await.map_err(|e| e.to_string())?;
    let mut got = 0u64;
    let mut st = r.bytes_stream();
    use tokio::io::AsyncWriteExt;
    while let Some(ch) = st.next().await {
        let ch = ch.map_err(|e| e.to_string())?;
        f.write_all(&ch).await.map_err(|e| e.to_string())?;
        got += ch.len() as u64;
        set(json!({"state": "downloading", "version": ver, "percent": (got * 100 / total).min(99), "error": ""}));
    }
    f.flush().await.map_err(|e| e.to_string())?;
    if size > 0 && got != size { return Err("файл скачан не полностью".into()); }
    Ok(())
}

pub fn start_loop() {
    tauri::async_runtime::spawn(async {
        tokio::time::sleep(Duration::from_secs(8)).await;
        loop { check().await; tokio::time::sleep(Duration::from_secs(600)).await; }
    });
}

pub fn set_channel(c: &str) -> Value {
    if !CHANNELS.contains(&c) { return json!({"channel": channel()}); }
    store::set_setting("channel", json!(c));
    log("update", format!("канал обновлений: {c}"));
    *FILE.lock().unwrap() = None;
    set(Value::Null);
    tauri::async_runtime::spawn(check());
    json!({"channel": c})
}

/// Установить скачанное обновление и перезапуститься.
pub fn install(app: &tauri::AppHandle) -> Result<(), String> {
    let f = FILE.lock().unwrap().clone().ok_or("обновление ещё не скачано")?;
    crate::engine::kill_now();
    crate::sys::proxy_off();
    crate::sys::ks_off(false);
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    #[cfg(windows)]
    {
        let q = |p: &std::path::Path| format!("'{}'", p.to_string_lossy().replace('\'', "''"));
        let s = format!("Start-Sleep -Milliseconds 800; Start-Process -Wait -FilePath {} -ArgumentList '/S'; Start-Process -FilePath {}", q(&f), q(&me));
        crate::sys::cmd("powershell").args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &s]).spawn().map_err(|e| e.to_string())?;
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(ai) = std::env::var("APPIMAGE") {
            let _ = std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755));
            std::fs::rename(&f, &ai).or_else(|_| std::fs::copy(&f, &ai).map(|_| ())).map_err(|e| format!("не заменил AppImage: {e}"))?;
            std::process::Command::new(&ai).spawn().map_err(|e| e.to_string())?;
        } else {
            let fs = f.to_string_lossy().to_string();
            let args: Vec<&str> = match pkg_kind() { Some("deb") => vec!["dpkg", "-i", &fs], Some("rpm") => vec!["rpm", "-U", "--force", &fs], Some("arch") => vec!["pacman", "-U", "--noconfirm", &fs], _ => return Err("неизвестный тип установки".into()) };
            let st = std::process::Command::new("pkexec").args(&args).status().map_err(|e| e.to_string())?;
            if !st.success() { return Err("установка отменена".into()); }
            std::process::Command::new(&me).spawn().map_err(|e| e.to_string())?;
        }
    }
    app.exit(0);
    Ok(())
}
