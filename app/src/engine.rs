//! Движок: подписка, DNS, пинг, процессы Xray (ядро) + sing-box (TUN/прокси), подключение и переключение.
use crate::api::{self, jcall};
use crate::log::{core_line, log};
use crate::{store, sys};
use mikaela_core::route::{normalize, Rule};
use mikaela_core::session::{all_hosts, build, Opts};
use mikaela_core::sub::{build_entries, hosts_of, parse, signature, Entry};
use mikaela_core::util::{safe_url, strip_flag};
use reqwest::Method;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

pub const XRAY_PORT: u16 = 10870;
pub const PRE_PORT: u16 = 10880;
pub const PROXY_PORT: u16 = 10860;

fn now_ms() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0) }
async fn sleep(ms: u64) { tokio::time::sleep(Duration::from_millis(ms)).await }

// ---------- состояние ----------
static ENTRIES: Mutex<Option<Vec<Entry>>> = Mutex::new(None);
static ENTRIES_AT: Mutex<i64> = Mutex::new(0);
static STALE: AtomicBool = AtomicBool::new(false);
static BG_BUSY: AtomicBool = AtomicBool::new(false);
static DISK: Mutex<Value> = Mutex::new(Value::Null); // {url, at, arr, ips}
pub static LAST_FAIL: Mutex<String> = Mutex::new(String::new());
pub static LAST_WARN: Mutex<String> = Mutex::new(String::new());
pub static OP: Mutex<&'static str> = Mutex::new("");
static STOPPING: AtomicBool = AtomicBool::new(false);
static RESTARTING: AtomicBool = AtomicBool::new(false);
static LEVEL: Mutex<String> = Mutex::new(String::new());
pub static CUR_TAG: Mutex<String> = Mutex::new(String::new());
pub static SINCE: Mutex<i64> = Mutex::new(0);
/// одна операция подключения/переключения за раз
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Proc { child: Child, tail: Arc<Mutex<String>>, name: &'static str }
static XRAY: Mutex<Option<Proc>> = Mutex::new(None);
static SB: Mutex<Option<Proc>> = Mutex::new(None);
static PRE: Mutex<Vec<Proc>> = Mutex::new(Vec::new());

pub static RES_DIR: OnceLock<PathBuf> = OnceLock::new();
pub fn bin_dir() -> PathBuf { RES_DIR.get().cloned().unwrap_or_else(|| PathBuf::from(".")).join("bin") }
pub fn exe(n: &str) -> String { if cfg!(windows) { format!("{n}.exe") } else { n.to_string() } }

pub fn entries() -> Vec<Entry> { ENTRIES.lock().unwrap().clone().unwrap_or_default() }
pub fn running() -> bool { alive(&XRAY) && alive(&SB) }
fn alive(p: &Mutex<Option<Proc>>) -> bool { p.lock().unwrap().is_some() }

// ---------- кэш подписки ----------
pub fn load_disk() { *DISK.lock().unwrap() = store::load_secret("sub-cache2.bin").unwrap_or(json!({})); }
fn save_disk() { let d = DISK.lock().unwrap().clone(); store::save_secret("sub-cache2.bin", Some(&d)); }
fn disk_url() -> Option<String> { DISK.lock().unwrap().get("url").and_then(Value::as_str).map(String::from) }

pub fn set_sub(id: String) -> bool {
    let mut c = api::CUR_SUB.lock().unwrap();
    if *c == id { return true; }
    *c = id.clone();
    drop(c);
    *ENTRIES.lock().unwrap() = None;
    *ENTRIES_AT.lock().unwrap() = 0;
    let ips = DISK.lock().unwrap().get("ips").cloned().unwrap_or(json!({}));
    *DISK.lock().unwrap() = json!({"url": null, "at": 0, "arr": null, "ips": ips});
    save_disk();
    log("sub", format!("выбрана подписка: {}", if id.is_empty() { "по умолчанию".into() } else { id }));
    true
}

fn ua() -> String { format!("MikaelaVPN/1.0 ({})", sys::OS_NAME) }
fn sub_headers() -> Vec<(&'static str, String)> {
    vec![("User-Agent", ua()), ("x-hwid", store::hwid()), ("x-device-os", sys::OS_NAME.into()), ("x-ver-os", sys::os_version()), ("x-device-model", sys::hostname())]
}

pub async fn get_sub() -> Result<Value, String> {
    let d = jcall(&format!("/cabinet/subscription{}", api::sq()), Method::GET, None).await?;
    if let Some(u) = d.get("subscription").and_then(|s| s.get("subscription_url")).and_then(Value::as_str) {
        if disk_url().as_deref() != Some(u) {
            let mut g = DISK.lock().unwrap();
            if !g.is_object() { *g = json!({}); }
            g["url"] = json!(u);
            drop(g); save_disk(); log("sub", "адрес подписки обновлён из кабинета");
        }
    }
    Ok(d)
}

async fn pull_arr(url: &str, fast: bool) -> Result<Vec<Value>, String> {
    let with_json = {
        let mut u = url::Url::parse(url).map_err(|_| "неверный адрес подписки".to_string())?;
        let p = format!("{}/json", u.path().trim_end_matches('/'));
        u.set_path(&p);
        u.to_string()
    };
    let mut last = String::new();
    for (u, label) in [(url.to_string(), "базовая ссылка"), (with_json, "ссылка /json")] {
        match api::nf(&u, Method::GET, &sub_headers(), None, if fast { 8000 } else { 15000 }, if fast { 1 } else { 2 }, "Панель недоступна").await {
            Ok(r) => {
                log("sub", format!("{label}: HTTP {}, {} байт", r.status.as_u16(), r.body.len()));
                let arr = match parse(&r.body) {
                    Ok(a) => a,
                    Err(e) => {
                        last = format!("{e} (HTTP {})", r.status.as_u16());
                        if matches!(r.status.as_u16(), 403 | 404) { last += " — панель не отдаёт подписку для User-Agent MikaelaVPN: добавьте Response Rule"; }
                        log("sub", &last); continue;
                    }
                };
                let (es, ph) = build_entries(&arr);
                if !es.is_empty() {
                    log("sub", format!("серверов: {}: {}", es.len(), es.iter().map(|e| format!("{}{}{}", e.tag, if e.auto { format!(" [авто, {} узлов]", e.count) } else { String::new() }, if e.udp { " [UDP]" } else { "" })).collect::<Vec<_>>().join("; ")));
                    return Ok(arr);
                }
                last = if ph > 0 { "панель вернула заглушку — вероятно, достигнут лимит устройств (удалите лишнее на вкладке «Устройства»)".into() } else { "в ответе нет подходящих серверов".into() };
                log("sub", &last);
            }
            Err(e) => { log("sub", format!("ошибка: {e}")); last = e; }
        }
    }
    Err(last)
}

async fn pull_entries(url: &str, fast: bool) -> Result<Vec<Entry>, String> {
    let arr = pull_arr(url, fast).await?;
    let es = build_entries(&arr).0;
    let ips = DISK.lock().unwrap().get("ips").cloned().unwrap_or(json!({}));
    *DISK.lock().unwrap() = json!({"url": url, "at": now_ms(), "arr": arr, "ips": ips});
    save_disk();
    STALE.store(false, Ordering::SeqCst);
    Ok(es)
}

async fn fetch_entries(fast: bool) -> Result<Vec<Entry>, String> {
    let cached = disk_url();
    let mut prev = String::new();
    if let Some(c) = &cached {
        log("sub", format!("подписка: {} (адрес из кэша)", safe_url(c)));
        match pull_entries(c, fast).await { Ok(e) => return Ok(e), Err(e) => { log("sub", format!("по сохранённому адресу не вышло: {e}")); prev = e; } }
    }
    let s = get_sub().await?;
    let url = s.get("subscription").and_then(|x| x.get("subscription_url")).and_then(Value::as_str).map(String::from)
        .ok_or("Нет активной подписки. Оформи её в боте или кабинете.")?;
    if Some(&url) == cached.as_ref() { return Err(format!("Не удалось получить подписку: {prev}")); }
    log("sub", format!("подписка: {} (адрес от кабинета)", safe_url(&url)));
    pull_entries(&url, fast).await.map_err(|e| format!("Не удалось получить подписку: {e}"))
}

pub async fn load_entries(force: bool, fast: bool) -> Result<Vec<Entry>, String> {
    if !force {
        if let Some(e) = ENTRIES.lock().unwrap().clone() { if now_ms() - *ENTRIES_AT.lock().unwrap() < 3_600_000 { return Ok(e); } }
    }
    match fetch_entries(fast).await {
        Ok(e) => { *ENTRIES.lock().unwrap() = Some(e.clone()); *ENTRIES_AT.lock().unwrap() = now_ms(); STALE.store(false, Ordering::SeqCst); Ok(e) }
        Err(err) => {
            let arr: Vec<Value> = DISK.lock().unwrap().get("arr").and_then(Value::as_array).cloned().unwrap_or_default();
            let es = build_entries(&arr).0;
            if !es.is_empty() {
                log("sub", format!("⚠ используем сохранённую подписку ({err})"));
                *ENTRIES.lock().unwrap() = Some(es.clone());
                *ENTRIES_AT.lock().unwrap() = now_ms() - 3_000_000;
                STALE.store(true, Ordering::SeqCst);
                return Ok(es);
            }
            Err(err)
        }
    }
}

fn view() -> Value {
    let es = entries();
    json!({
        "list": es.iter().map(|e| json!({"tag": e.tag, "desc": e.desc, "auto": e.auto, "count": e.count, "proto": e.proto, "net": e.net, "sec": e.sec, "udp": e.udp})).collect::<Vec<_>>(),
        "at": *ENTRIES_AT.lock().unwrap(), "stale": STALE.load(Ordering::SeqCst), "sig": signature(&es)
    })
}
pub fn refresh_bg() {
    if BG_BUSY.swap(true, Ordering::SeqCst) { return; }
    tauri::async_runtime::spawn(async { let _ = load_entries(true, false).await; BG_BUSY.store(false, Ordering::SeqCst); });
}
pub async fn servers(force: bool) -> Result<Value, String> {
    if !force {
        let none = ENTRIES.lock().unwrap().is_none();
        if none {
            let arr: Vec<Value> = DISK.lock().unwrap().get("arr").and_then(Value::as_array).cloned().unwrap_or_default();
            let es = build_entries(&arr).0;
            if !es.is_empty() {
                *ENTRIES.lock().unwrap() = Some(es);
                *ENTRIES_AT.lock().unwrap() = DISK.lock().unwrap().get("at").and_then(Value::as_i64).unwrap_or(0);
                STALE.store(true, Ordering::SeqCst);
                log("sub", "список серверов из кэша");
            }
        }
        if !entries().is_empty() {
            if now_ms() - *ENTRIES_AT.lock().unwrap() > 3_600_000 { refresh_bg(); }
            return Ok(view());
        }
    }
    load_entries(true, false).await?;
    Ok(view())
}

// ---------- DNS ----------
fn disk_ip(h: &str) -> Option<String> { DISK.lock().unwrap().get("ips").and_then(|m| m.get(h)).and_then(Value::as_str).map(String::from) }

pub async fn resolve_host(h: &str) -> Option<String> {
    if h.parse::<std::net::IpAddr>().is_ok() { return Some(h.to_string()); }
    match tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host((h, 443))).await {
        Ok(Ok(mut it)) => { if let Some(a) = it.find(|a| a.is_ipv4()) { return Some(a.ip().to_string()); } }
        _ => log("dns", format!("{h}: системный DNS не ответил")),
    }
    for u in [format!("https://1.1.1.1/dns-query?name={h}&type=A"), format!("https://8.8.8.8/resolve?name={h}&type=A")] {
        let r = api::http().get(&u).header("accept", "application/dns-json").timeout(Duration::from_secs(5)).send().await;
        if let Ok(r) = r {
            if let Ok(j) = r.json::<Value>().await {
                if let Some(a) = j.get("Answer").and_then(Value::as_array).and_then(|a| a.iter().find(|x| x["type"] == 1)) {
                    log("dns", format!("{h}: получен через DoH"));
                    return a.get("data").and_then(Value::as_str).map(String::from);
                }
            }
        }
    }
    let old = disk_ip(h);
    if old.is_some() { log("dns", format!("{h}: используем прошлый IP из кэша")); }
    old
}

pub async fn resolve_all(hosts: &[String], cached: bool) -> HashMap<String, String> {
    let t0 = std::time::Instant::now();
    let rs = futures_util::future::join_all(hosts.iter().map(|h| async move {
        let ip = if cached { disk_ip(h) } else { None };
        let ip = match ip { Some(i) => Some(i), None => resolve_host(h).await };
        (h.clone(), ip)
    })).await;
    let mut map = HashMap::new();
    {
        let mut d = DISK.lock().unwrap();
        if !d.is_object() { *d = json!({}); }
        if !d.get("ips").map(Value::is_object).unwrap_or(false) { d["ips"] = json!({}); }
        for (h, ip) in rs {
            match ip {
                Some(ip) => { if h.parse::<std::net::IpAddr>().is_err() { d["ips"][&h] = json!(ip); } map.insert(h, ip); }
                None => log("dns", format!("{h}: IP определить не удалось")),
            }
        }
    }
    save_disk();
    let named: Vec<String> = map.iter().filter(|(h, _)| h.parse::<std::net::IpAddr>().is_err()).map(|(h, ip)| format!("{h}→{ip}")).collect();
    log("dns", format!("адреса серверов: {} ({} мс)", if named.is_empty() { "—".into() } else { named.join(", ") }, t0.elapsed().as_millis()));
    map
}

// ---------- процессы ----------
async fn port_open(port: u16, ms: u64) -> bool {
    matches!(tokio::time::timeout(Duration::from_millis(ms), TcpStream::connect(("127.0.0.1", port))).await, Ok(Ok(_)))
}
async fn free_port(port: u16) -> bool {
    for _ in 0..12 { if !port_open(port, 300).await { return true; } sleep(300).await; }
    false
}

fn spawn(name: &'static str, exe_name: &str, args: &[String], cwd: &PathBuf, env: &[(&str, String)]) -> Result<Proc, String> {
    let path = cwd.join(exe_name);
    let mut c = Command::new(&path);
    c.args(args).current_dir(cwd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    for (k, v) in env { c.env(k, v); }
    #[cfg(windows)]
    c.creation_flags(0x0800_0000);
    let mut child = c.spawn().map_err(|e| { log(name, format!("не запустился: {e}")); format!("{name} не запустился: {e}") })?;
    log(name, format!("запуск: {exe_name} {} (pid {})", args.iter().map(|a| a.rsplit(['/', '\\']).next().unwrap_or(a)).collect::<Vec<_>>().join(" "), child.id().unwrap_or(0)));
    let tail = Arc::new(Mutex::new(String::new()));
    let feed = |r: Box<dyn tokio::io::AsyncRead + Unpin + Send>, tail: Arc<Mutex<String>>| {
        tauri::async_runtime::spawn(async move {
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                if l.trim().is_empty() { continue; }
                core_line(name, &l);
                let mut t = tail.lock().unwrap();
                t.push('\n'); t.push_str(&l);
                if t.len() > 1500 { let cut = t.len() - 1500; let cut = (cut..t.len()).find(|i| t.is_char_boundary(*i)).unwrap_or(0); t.drain(..cut); }
            }
        });
    };
    if let Some(o) = child.stdout.take() { feed(Box::new(o), tail.clone()); }
    if let Some(e) = child.stderr.take() { feed(Box::new(e), tail.clone()); }
    Ok(Proc { child, tail, name })
}
fn tail_of(p: &Proc) -> String { p.tail.lock().unwrap().trim().to_string() }

fn save_pids() {
    let mut v: Vec<u32> = Vec::new();
    for m in [&XRAY, &SB] { if let Some(p) = m.lock().unwrap().as_ref() { if let Some(i) = p.child.id() { v.push(i); } } }
    for p in PRE.lock().unwrap().iter() { if let Some(i) = p.child.id() { v.push(i); } }
    store::write_json("pids.json", &json!(v));
}
pub fn kill_orphans() {
    if let Some(a) = store::read_json("pids.json").as_array() {
        for pid in a.iter().filter_map(Value::as_u64) { if sys::kill_if_core(pid as u32) { log("app", format!("остановлен старый процесс {pid}")); } }
    }
    let _ = std::fs::remove_file(store::file("pids.json"));
}

/// Следит за процессами: если ядро упало само — останавливаем всё (Kill Switch включится, если он включён).
pub fn start_watchdog() {
    tauri::async_runtime::spawn(async {
        loop {
            sleep(500).await;
            if !OP.lock().unwrap().is_empty() { continue; } // идёт подключение или переключение — им виднее
            for (m, what) in [(&XRAY, "Xray неожиданно остановился"), (&SB, "sing-box (TUN) остановился")] {
                let died = {
                    let mut g = m.lock().unwrap();
                    match g.as_mut() {
                        Some(p) => match p.child.try_wait() {
                            Ok(Some(st)) => { log(p.name, format!("завершился: {st}")); let t = tail_of(p); *g = None; Some(t) }
                            _ => None,
                        },
                        None => None,
                    }
                };
                if let Some(t) = died {
                    if !STOPPING.load(Ordering::SeqCst) && !RESTARTING.load(Ordering::SeqCst) {
                        *LAST_FAIL.lock().unwrap() = format!("{what}: {t}");
                        let _g = SERIAL.lock().await;
                        stop_all("упал").await;
                    }
                }
            }
            PRE.lock().unwrap().retain_mut(|p| !matches!(p.child.try_wait(), Ok(Some(_))));
        }
    });
}

fn check_bins() -> Result<(), String> {
    let mut miss = Vec::new();
    let mut need = vec![exe("xray"), exe("sing-box"), "geoip.dat".into(), "geosite.dat".into()];
    if cfg!(windows) { need.push("wintun.dll".into()); }
    for f in need {
        match std::fs::metadata(bin_dir().join(&f)) {
            Ok(m) => log("bin", format!("{f}: {} КБ", m.len() / 1024)),
            Err(_) => { log("bin", format!("{f}: ОТСУТСТВУЕТ в {}", bin_dir().display())); miss.push(f); }
        }
    }
    if miss.is_empty() { Ok(()) } else { Err(format!("В приложении нет файлов: {}. Переустановите приложение.", miss.join(", "))) }
}

fn level() -> String { let l = LEVEL.lock().unwrap().clone(); if l.is_empty() { "warning".into() } else { l } }

async fn start_xray_proc(name: &'static str, cfg: &Value, port: u16, file: &str) -> Result<Proc, String> {
    if !free_port(port).await { return Err(format!("Порт {port} занят другим процессом. Закройте лишние копии Xray/клиентов.")); }
    let f = store::file(file);
    std::fs::write(&f, serde_json::to_vec_pretty(cfg).unwrap()).map_err(|e| e.to_string())?;
    spawn(name, &exe("xray"), &["run".into(), "-c".into(), f.to_string_lossy().into()], &bin_dir(), &[("XRAY_LOCATION_ASSET", bin_dir().to_string_lossy().into())])
}

async fn wait_port(m: &Mutex<Option<Proc>>, port: u16, tries: u32) -> Result<u32, String> {
    for i in 0..tries {
        sleep(300).await;
        let gone = { let mut g = m.lock().unwrap(); match g.as_mut() { None => Some(String::new()), Some(p) => match p.child.try_wait() { Ok(Some(_)) => { let t = tail_of(p); *g = None; Some(t) } _ => None } } };
        if let Some(t) = gone { return Err(format!("Xray остановился: {}", if t.is_empty() { "нет вывода".into() } else { t })); }
        if port_open(port, 400).await { return Ok((i + 1) * 300); }
    }
    let t = m.lock().unwrap().as_ref().map(tail_of).unwrap_or_default();
    Err(format!("Xray не открыл порт {port}: {t}"))
}

async fn start_xray(e: &Entry, ips: &HashMap<String, String>) -> Result<(), String> {
    let cfg = mikaela_core::sub::xray_config(&e.cfg, &level(), ips, XRAY_PORT);
    log("xray", format!("сервер «{}»{}", e.tag, if e.auto { format!(" (автовыбор, {} узлов)", e.count) } else { String::new() }));
    let p = start_xray_proc("xray", &cfg, XRAY_PORT, "xray-config.json").await?;
    *XRAY.lock().unwrap() = Some(p);
    save_pids();
    let ms = wait_port(&XRAY, XRAY_PORT, 40).await?;
    log("xray", format!("socks-порт {XRAY_PORT} готов ({ms} мс)"));
    Ok(())
}

/// HTTP-запрос к 1.1.1.1:80 через локальный SOCKS Xray: проверяет, что через сервер реально идёт трафик.
pub async fn socks_probe(ms: u64, port: u16) -> Result<(u16, u128), String> {
    let t0 = std::time::Instant::now();
    let f = async {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.map_err(|e| e.to_string())?;
        s.write_all(&[5, 1, 0]).await.map_err(|e| e.to_string())?;
        let mut b = [0u8; 2];
        s.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        if b != [5, 0] { return Err("socks: отказ".to_string()); }
        s.write_all(&[5, 1, 0, 1, 1, 1, 1, 1, 0, 80]).await.map_err(|e| e.to_string())?;
        let mut h = [0u8; 4];
        s.read_exact(&mut h).await.map_err(|e| e.to_string())?;
        if h[1] != 0 { return Err(format!("socks: ошибка {} (сервер не принял соединение)", h[1])); }
        let rest = match h[3] { 1 => 6, 4 => 18, _ => { let mut l = [0u8; 1]; s.read_exact(&mut l).await.map_err(|e| e.to_string())?; l[0] as usize + 2 } };
        let mut skip = vec![0u8; rest];
        s.read_exact(&mut skip).await.map_err(|e| e.to_string())?;
        s.write_all(b"GET / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n").await.map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 64];
        let mut n = 0;
        while n < 12 { let k = s.read(&mut buf[n..]).await.map_err(|e| e.to_string())?; if k == 0 { break; } n += k; }
        let t = String::from_utf8_lossy(&buf[..n]).to_string();
        let code = t.strip_prefix("HTTP/1.").and_then(|x| x.get(2..5)).and_then(|c| c.parse().ok()).ok_or("нет ответа HTTP")?;
        Ok((code, t0.elapsed().as_millis()))
    };
    tokio::time::timeout(Duration::from_millis(ms), f).await.map_err(|_| format!("нет ответа за {} с", ms / 1000))?
}

async fn verify(e: &Entry) -> Result<(), String> {
    let tries = if e.auto { 3 } else { 2 };
    let mut last = String::new();
    for i in 0..tries {
        match socks_probe(7000, XRAY_PORT).await {
            Ok((c, ms)) => { log("xray", format!("проверка канала через «{}»: HTTP {c}, {ms} мс ✓", e.tag)); return Ok(()); }
            Err(err) => { log("xray", format!("проверка канала #{}: {err}", i + 1)); last = err; }
        }
        sleep(1200).await;
    }
    Err(format!("Через сервер «{}» трафик не идёт ({last}). Сервер недоступен или заблокирован — выберите другой.", e.tag))
}

pub fn rules() -> Vec<Rule> {
    let j = store::read_json("routing.json");
    let mut rs: Vec<Rule> = j.get("rules").and_then(|r| serde_json::from_value(r.clone()).ok()).unwrap_or_default();
    if j.get("rules").is_none() {
        // миграция со старых версий: списки «напрямую» и отдельная предварительная маршрутизация
        for a in j.get("apps").and_then(Value::as_array).into_iter().flatten() {
            rs.push(Rule { kind: "app".into(), value: a["name"].as_str().unwrap_or("").into(), action: "direct".into(), servers: vec![], path: a["path"].as_str().map(String::from) });
        }
        for d in j.get("domains").and_then(Value::as_array).into_iter().flatten() {
            rs.push(Rule { kind: "domain".into(), value: d.as_str().unwrap_or("").into(), action: "direct".into(), servers: vec![], path: None });
        }
        for r in store::read_json("prerouting.json").get("rules").and_then(Value::as_array).into_iter().flatten() {
            rs.push(Rule { kind: r["kind"].as_str().unwrap_or("").into(), value: r["value"].as_str().unwrap_or("").into(), action: "server".into(), servers: vec![r["server"].as_str().unwrap_or("").into()], path: r["path"].as_str().map(String::from) });
        }
    }
    normalize(&rs, sys::PLATFORM)
}
pub fn save_rules(v: &Value) -> Value {
    let rs: Vec<Rule> = v.get("rules").and_then(|r| serde_json::from_value(r.clone()).ok()).unwrap_or_default();
    let n = normalize(&rs, sys::PLATFORM);
    let out = json!({"rules": n});
    store::write_json("routing.json", &out);
    log("app", format!("маршрутизация: правил {} (на серверы: {})", n.len(), n.iter().filter(|r| r.action == "server").count()));
    out
}
pub fn mode() -> String { if store::settings().get("mode").and_then(Value::as_str) == Some("proxy") { "proxy".into() } else { "tun".into() } }

pub async fn stop_all(reason: &str) {
    if reason.contains("упал") { sys::ks_on(); } else if reason != "ошибка" && reason != "ошибка переключения" { sys::ks_off(false); }
    STOPPING.store(true, Ordering::SeqCst);
    sys::proxy_off();
    let mut had = false;
    for m in [&SB, &XRAY] { if let Some(mut p) = m.lock().unwrap().take() { let _ = p.child.start_kill(); had = true; } }
    for mut p in PRE.lock().unwrap().drain(..) { let _ = p.child.start_kill(); }
    save_pids();
    if had { log("app", format!("остановлено: {reason}")); }
    sleep(150).await;
    STOPPING.store(false, Ordering::SeqCst);
    *SINCE.lock().unwrap() = 0;
    crate::rpc::update();
}

pub fn kill_now() {
    for m in [&SB, &XRAY] { if let Some(mut p) = m.lock().unwrap().take() { let _ = p.child.start_kill(); } }
    for mut p in PRE.lock().unwrap().drain(..) { let _ = p.child.start_kill(); }
}

pub async fn connect(o: Value) -> Result<Value, String> {
    stop_all("перед подключением").await;
    *LAST_FAIL.lock().unwrap() = String::new();
    let lvl = o.get("logLevel").and_then(Value::as_str).filter(|l| ["info", "debug"].contains(l)).unwrap_or("warning");
    *LEVEL.lock().unwrap() = lvl.into();
    let want = o.get("server").and_then(Value::as_str).unwrap_or("").to_string();
    log("app", format!("=== подключение: сервер «{}», логи: {lvl} ===", if want.is_empty() { "—" } else { &want }));
    let r = async {
        check_bins()?;
        if let Some(hp) = sys::other_vpn_adapter() {
            let w = format!("Найден активный сетевой адаптер «{hp}» (Happ или другой VPN). Закройте его полностью — два TUN конфликтуют.");
            log("app", format!("⚠ {w}"));
            *LAST_WARN.lock().unwrap() = w;
        }
        let all = load_entries(true, true).await?;
        let e = all.iter().find(|e| e.tag == want).or(all.first()).cloned().ok_or("Нет серверов")?;
        *CUR_TAG.lock().unwrap() = e.tag.clone();
        let rs = rules();
        let md = mode();
        // все адреса заранее: DNS не нужен ядру в момент подключения, а IP серверов исключаются из TUN
        let ips = resolve_all(&all_hosts(&all), true).await;
        let s = build(&e, &all, &rs, &ips, &Opts {
            platform: sys::PLATFORM, mode: md.clone(), level: level(), xray_port: XRAY_PORT, pre_port: PRE_PORT, proxy_port: PROXY_PORT,
            exclude: ips.values().cloned().collect(),
        });
        start_xray(&e, &ips).await?;
        verify(&e).await?;
        // предварительная маршрутизация: по Xray на каждый сервер из правил
        let mut bad: Vec<String> = s.missing.iter().map(|m| strip_flag(m)).collect();
        for m in &s.missing { log("pre", format!("сервер «{m}» не найден в подписке — трафик его правил блокируется")); }
        let pres = futures_util::future::join_all(s.xray.iter().skip(1).map(|x| async move {
            let r = async {
                let p = start_xray_proc("xray-pre", &x.cfg, x.port, &format!("xray-pre-{}.json", x.port - PRE_PORT)).await?;
                let tail = p.tail.clone();
                PRE.lock().unwrap().push(p);
                for _ in 0..120 { sleep(250).await; if port_open(x.port, 300).await { return Ok(()); } }
                Err(format!("Xray не открыл порт: {}", tail.lock().unwrap().lines().last().unwrap_or("")))
            }.await;
            if let Err(err) = &r { log("pre", format!("«{}»: {err} — трафик его правил блокируется", x.server)); }
            else {
                let (srv, port) = (x.server.clone(), x.port);
                tauri::async_runtime::spawn(async move {
                    match socks_probe(15000, port).await {
                        Ok((_, ms)) => log("pre", format!("«{srv}»: канал работает, {ms} мс ✓")),
                        Err(e) => log("pre", format!("«{srv}»: проверочный запрос не прошёл ({e}), трафик правила идёт через этот сервер")),
                    }
                });
            }
            (x.server.clone(), r)
        })).await;
        for (srv, r) in pres { if r.is_err() { bad.push(strip_flag(&srv)); } }
        save_pids();
        if !bad.is_empty() { *LAST_WARN.lock().unwrap() = format!("Маршрутизация на сервер: не удалось запустить канал ({}). Трафик этих правил заблокирован.", bad.join(", ")); }
        start_singbox(&s.singbox, &md).await?;
        if md == "proxy" { sys::proxy_on(PROXY_PORT); }
        log("app", format!("подключено ({})", if md == "proxy" { "системный прокси" } else { "TUN" }));
        *SINCE.lock().unwrap() = now_ms() / 1000;
        crate::rpc::update();
        tauri::async_runtime::spawn(after_connect_test());
        tauri::async_runtime::spawn(async { sleep(6000).await; refresh_bg(); });
        Ok::<_, String>(json!(true))
    }.await;
    if let Err(e) = &r { log("app", format!("ОШИБКА подключения: {e}")); stop_all("ошибка").await; }
    r
}

async fn start_singbox(cfg: &Value, md: &str) -> Result<(), String> {
    let f = store::file("singbox-config.json");
    std::fs::write(&f, serde_json::to_vec_pretty(cfg).unwrap()).map_err(|e| e.to_string())?;
    let dir = sys::singbox_dir(md != "proxy")?;
    let p = spawn("sing-box", &exe("sing-box"), &["run".into(), "-c".into(), f.to_string_lossy().into(), "-D".into(), store::dir().to_string_lossy().into()], &dir, &[])?;
    *SB.lock().unwrap() = Some(p);
    save_pids();
    for _ in 0..8 {
        sleep(400).await;
        let gone = { let mut g = SB.lock().unwrap(); match g.as_mut() { None => Some(String::new()), Some(p) => match p.child.try_wait() { Ok(Some(_)) => { let t = tail_of(p); *g = None; Some(t) } _ => None } } };
        if let Some(t) = gone { return Err(format!("sing-box остановился: {}", if t.is_empty() { "нет вывода".into() } else { t })); }
    }
    log("sing-box", if md == "proxy" { "прокси-вход запущен" } else { "TUN запущен" });
    if md != "proxy" { tokio::task::spawn_blocking(sys::log_adapters); }
    Ok(())
}

async fn after_connect_test() {
    sleep(1500).await;
    for (name, url) in [("gstatic 204", "http://www.gstatic.com/generate_204"), ("внешний IP", "https://api.ipify.org")] {
        let t = std::time::Instant::now();
        match api::http().get(url).timeout(Duration::from_secs(10)).send().await {
            Ok(r) => { let st = r.status().as_u16(); let b = if name == "внешний IP" { format!(" → {}", r.text().await.unwrap_or_default().chars().take(40).collect::<String>()) } else { String::new() }; log("test", format!("{name}: HTTP {st}, {} мс{b}", t.elapsed().as_millis())); }
            Err(e) => log("test", format!("{name}: ОШИБКА {e} — канал Xray проверен, значит проблема в TUN/DNS")),
        }
    }
}

pub async fn pick(tag: String) -> Result<Value, String> {
    *CUR_TAG.lock().unwrap() = tag.clone();
    if !running() { return Ok(json!(true)); }
    let Some(e) = entries().into_iter().find(|x| x.tag == tag) else { return Ok(json!(false)) };
    *OP.lock().unwrap() = "switch";
    log("app", format!("переключение на «{tag}»"));
    let r = async {
        let ips = resolve_all(&hosts_of(&e.cfg), true).await;
        RESTARTING.store(true, Ordering::SeqCst);
        if let Some(mut p) = XRAY.lock().unwrap().take() { let _ = p.child.start_kill(); }
        sleep(350).await;
        start_xray(&e, &ips).await?;
        verify(&e).await
    }.await;
    RESTARTING.store(false, Ordering::SeqCst);
    *OP.lock().unwrap() = "";
    if let Err(err) = r { stop_all("ошибка переключения").await; return Err(err); }
    Ok(json!(true))
}

// ---------- пинг ----------
async fn tcp_ping(h: &mikaela_core::Host) -> mikaela_core::ping::Ping {
    let ip = resolve_host(&h.host).await;
    let Some(ip) = ip else { return mikaela_core::ping::Ping { ms: -1, why: "DNS не резолвит".into() } };
    let h = h.clone();
    tokio::task::spawn_blocking(move || mikaela_core::ping::tcp(&h, Some(&ip), Duration::from_secs(3))).await
        .unwrap_or(mikaela_core::ping::Ping { ms: -1, why: "ошибка".into() })
}

static PING_UDP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// UDP/Hysteria: временный Xray на отдельном порту, реальная задержка через сервер.
async fn proxy_ping(e: &Entry) -> mikaela_core::ping::Ping {
    let _g = PING_UDP.lock().await;
    let port = XRAY_PORT + 1;
    let ips = resolve_all(&hosts_of(&e.cfg), true).await;
    let cfg = mikaela_core::sub::xray_config(&e.cfg, "none", &ips, port);
    let mut p = match start_xray_proc("xray-ping", &cfg, port, "xray-ping.json").await { Ok(p) => p, Err(err) => return mikaela_core::ping::Ping { ms: -1, why: err } };
    let mut up = false;
    for _ in 0..25 { sleep(150).await; if port_open(port, 250).await { up = true; break; } }
    let r = if !up { mikaela_core::ping::Ping { ms: -1, why: "xray не стартовал".into() } } else {
        match socks_probe(7000, port).await { Ok((_, ms)) => mikaela_core::ping::Ping { ms: ms as i32, why: String::new() }, Err(err) => mikaela_core::ping::Ping { ms: -1, why: format!("UDP: {err}") } }
    };
    let _ = p.child.start_kill();
    r
}

async fn ping_one(e: &Entry) -> mikaela_core::ping::Ping {
    if e.udp { return proxy_ping(e).await; }
    let rs = futures_util::future::join_all(e.hosts.iter().map(tcp_ping)).await;
    match rs.iter().filter(|r| r.ms >= 0).map(|r| r.ms).min() {
        Some(ms) => mikaela_core::ping::Ping { ms, why: String::new() },
        None => { let mut w: Vec<String> = Vec::new(); for r in rs { if !w.contains(&r.why) { w.push(r.why); } } mikaela_core::ping::Ping { ms: -1, why: w.join(" / ") } }
    }
}

pub async fn ping_many(tags: Vec<String>) -> Value {
    let es = entries();
    let rs = futures_util::future::join_all(tags.iter().map(|t| { let e = es.iter().find(|x| &x.tag == t).cloned(); async move {
        match e { Some(e) => ping_one(&e).await, None => mikaela_core::ping::Ping { ms: -1, why: String::new() } }
    } })).await;
    let mut out = serde_json::Map::new();
    let mut lg = Vec::new();
    for (t, r) in tags.iter().zip(rs) {
        lg.push(format!("{}: {}", strip_flag(t), if r.ms < 0 { format!("— ({})", if r.why.is_empty() { "?" } else { &r.why }) } else { format!("{} мс", r.ms) }));
        out.insert(t.clone(), json!(r.ms));
    }
    log("ping", lg.join("; "));
    Value::Object(out)
}

pub fn status() -> Value {
    let e = std::mem::take(&mut *LAST_FAIL.lock().unwrap());
    let w = std::mem::take(&mut *LAST_WARN.lock().unwrap());
    let op = *OP.lock().unwrap();
    json!({"running": running() || op == "switch", "op": op, "error": e, "warn": w, "ea": *ENTRIES_AT.lock().unwrap(), "stale": STALE.load(Ordering::SeqCst)})
}

