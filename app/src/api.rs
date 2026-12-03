//! Личный кабинет (Bedolaga cabinet API): вход, токены, подписка, устройства, баланс, продление.
use crate::log::log;
use crate::store;
use mikaela_core::util::safe_url;
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const CABINET: &str = "https://cabinet.mikaelavpn.xyz";
pub fn base() -> String { std::env::var("MIKAELA_API").unwrap_or_else(|_| CABINET.to_string()) }

pub static SESSION: Mutex<Option<Value>> = Mutex::new(None); // {access, refresh, user}
static PREFIX: Mutex<Option<String>> = Mutex::new(None);
pub static CUR_SUB: Mutex<String> = Mutex::new(String::new());
pub static TG_CANCEL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn http() -> &'static reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| reqwest::Client::builder().connect_timeout(Duration::from_secs(8)).build().expect("http"))
}

pub fn load() { *SESSION.lock().unwrap() = store::load_secret("session2.bin"); }
fn save() { let s = SESSION.lock().unwrap().clone(); store::save_secret("session2.bin", s.as_ref()); }
pub fn user() -> Option<Value> { SESSION.lock().unwrap().as_ref().map(|s| s.get("user").cloned().unwrap_or(Value::Null)) }
fn tok(k: &str) -> Option<String> { SESSION.lock().unwrap().as_ref().and_then(|s| s.get(k)).and_then(Value::as_str).map(String::from) }

pub fn sq() -> String { let c = CUR_SUB.lock().unwrap(); if c.is_empty() { String::new() } else { format!("?subscription_id={}", enc(&c)) } }
pub fn sq2() -> String { let c = CUR_SUB.lock().unwrap(); if c.is_empty() { String::new() } else { format!("&subscription_id={}", enc(&c)) } }
pub fn enc(s: &str) -> String { url::form_urlencoded::byte_serialize(s.as_bytes()).collect() }

fn why(e: &reqwest::Error) -> String {
    if e.is_timeout() { "таймаут".into() } else if e.is_connect() { "нет соединения".into() } else { e.to_string().chars().take(120).collect() }
}

pub struct Resp { pub status: StatusCode, pub json: bool, pub body: String }
impl Resp {
    pub fn ok(&self) -> bool { self.status.is_success() }
    pub fn val(&self) -> Value { serde_json::from_str(&self.body).unwrap_or(Value::Null) }
}

/// Запрос с повтором (GET — всегда, остальные — только при ошибке соединения).
pub async fn nf(url: &str, method: Method, headers: &[(&str, String)], body: Option<&Value>, timeout: u64, tries: u32, label: &str) -> Result<Resp, String> {
    let t0 = Instant::now();
    let mut err = String::new();
    for i in 0..tries {
        let mut rq = http().request(method.clone(), url).timeout(Duration::from_millis(timeout));
        for (k, v) in headers { rq = rq.header(*k, v); }
        if let Some(b) = body { rq = rq.json(b); }
        match rq.send().await {
            Ok(r) => {
                let status = r.status();
                let json = r.headers().get("content-type").and_then(|v| v.to_str().ok()).map(|v| v.contains("json")).unwrap_or(false);
                let body = r.text().await.unwrap_or_default();
                log("net", format!("{method} {} → {} ({} мс)", safe_url(url), status.as_u16(), t0.elapsed().as_millis()));
                return Ok(Resp { status, json, body });
            }
            Err(e) => {
                err = why(&e);
                log("net", format!("{method} {} ✗ {err} (попытка {}/{tries})", safe_url(url), i + 1));
                if method != Method::GET && !e.is_connect() { break; }
                if i + 1 < tries { tokio::time::sleep(Duration::from_millis(600)).await; }
            }
        }
    }
    Err(format!("{label} ({err})"))
}

/// Кабинет: пробуем BASE и BASE/api, запоминаем рабочий префикс.
pub async fn raw(p: &str, method: Method, body: Option<&Value>, auth: Option<&str>) -> Result<Resp, String> {
    let h: Vec<(&str, String)> = auth.map(|t| vec![("Authorization", format!("Bearer {t}"))]).unwrap_or_default();
    let pre = PREFIX.lock().unwrap().clone();
    if let Some(pf) = pre { return nf(&format!("{}{pf}{p}", base()), method, &h, body, 10000, 2, "Нет связи с сервером").await; }
    let mut last: Result<Resp, String> = Err("API не найден".into());
    for pf in ["", "/api"] {
        match nf(&format!("{}{pf}{p}", base()), method.clone(), &h, body, 10000, 2, "Нет связи с сервером").await {
            Ok(r) if r.json => { *PREFIX.lock().unwrap() = Some(pf.into()); log("net", format!("API prefix: \"{pf}\"")); return Ok(r); }
            other => last = other,
        }
    }
    match last { Err(e) => Err(e), Ok(_) => Err(format!("API не найден по адресу {}", base())) }
}

async fn refresh() -> bool {
    let Some(rt) = tok("refresh") else { return false };
    match raw("/cabinet/auth/refresh", Method::POST, Some(&json!({"refresh_token": rt})), None).await {
        Ok(r) if r.ok() => {
            let d = r.val();
            let mut g = SESSION.lock().unwrap();
            if let Some(s) = g.as_mut() {
                if let Some(a) = d.get("access_token") { s["access"] = a.clone(); }
                if let Some(x) = d.get("refresh_token").filter(|x| x.is_string()) { s["refresh"] = x.clone(); }
            }
            drop(g); save(); log("auth", "токен обновлён"); true
        }
        Ok(r) => { log("auth", format!("refresh отклонён: {}", r.status)); *SESSION.lock().unwrap() = None; save(); false }
        Err(e) => { log("auth", format!("refresh ошибка: {e}")); false }
    }
}

pub async fn authed(p: &str, method: Method, body: Option<&Value>) -> Result<Resp, String> {
    for _ in 0..2 {
        let Some(a) = tok("access") else { return Err("AUTH".into()) };
        let r = raw(p, method.clone(), body, Some(&a)).await?;
        if r.status != StatusCode::UNAUTHORIZED { return Ok(r); }
        if !refresh().await { return Err("AUTH".into()); }
    }
    Err("AUTH".into())
}

pub fn err_text(d: &Value, def: &str) -> String {
    match d.get("detail") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a.iter().filter_map(|i| i.get("msg").and_then(Value::as_str)).collect::<Vec<_>>().join("; "),
        Some(Value::Object(o)) => o.get("message").or_else(|| o.get("error")).and_then(Value::as_str).unwrap_or(def).to_string(),
        _ => d.get("message").and_then(Value::as_str).unwrap_or(def).to_string(),
    }
}

pub async fn jcall(p: &str, method: Method, body: Option<Value>) -> Result<Value, String> {
    let r = authed(p, method.clone(), body.as_ref()).await?;
    let d = r.val();
    if !r.ok() {
        log("api", format!("{method} {p} → {}: {}", r.status.as_u16(), err_text(&d, "")));
        return Err(err_text(&d, &format!("Ошибка {}", r.status.as_u16())));
    }
    log("api", format!("{method} {p} → {}", r.status.as_u16()));
    Ok(if d.is_null() { json!({}) } else { d })
}

// ---------- аккаунт ----------
pub fn set_auth(d: &Value) -> Value {
    let u = d.get("user").cloned().unwrap_or(Value::Null);
    *SESSION.lock().unwrap() = Some(json!({"access": d["access_token"], "refresh": d["refresh_token"], "user": u}));
    save(); log("auth", "вход выполнен");
    u
}
pub fn set_tokens(a: &str, r: &str) {
    *SESSION.lock().unwrap() = Some(json!({"access": a, "refresh": r, "user": null}));
    save();
}

pub async fn login(email: String, password: String) -> Result<Value, String> {
    let r = raw("/cabinet/auth/email/login", Method::POST, Some(&json!({"email": email, "password": password})), None).await?;
    if !r.ok() {
        log("auth", format!("вход по email: отказ {}", r.status));
        return Err(err_text(&r.val(), "Неверная почта или пароль. Если вход был через Telegram/Google — пароль не задан: нажми «Забыли пароль?»"));
    }
    Ok(set_auth(&r.val()))
}
pub async fn register(email: String, password: String, name: String) -> Result<Value, String> {
    let mut b = json!({"email": email, "password": password, "language": "ru"});
    if !name.is_empty() { b["first_name"] = json!(name); }
    let r = raw("/cabinet/auth/email/register/standalone", Method::POST, Some(&b), None).await?;
    let d = r.val();
    if !r.ok() { return Err(err_text(&d, "Не удалось зарегистрироваться")); }
    Ok(json!(d.get("message").and_then(Value::as_str).unwrap_or("Письмо отправлено. Подтвердите почту и войдите.")))
}
pub async fn forgot(email: String) -> Result<Value, String> {
    let r = raw("/cabinet/auth/password/forgot", Method::POST, Some(&json!({"email": email})), None).await?;
    if !r.ok() { return Err(err_text(&r.val(), "Не удалось отправить письмо")); }
    Ok(json!("Если такой аккаунт есть, письмо со ссылкой для пароля отправлено."))
}
pub async fn tg_login(app: &tauri::AppHandle) -> Result<Value, String> {
    use std::sync::atomic::Ordering;
    TG_CANCEL.store(false, Ordering::SeqCst);
    let r = raw("/cabinet/auth/deeplink/request", Method::POST, None, None).await?;
    let d = r.val();
    let token = d.get("token").and_then(Value::as_str).filter(|_| r.ok()).ok_or("Вход через Telegram недоступен")?.to_string();
    let bot = d.get("bot_username").and_then(Value::as_str).unwrap_or("");
    crate::sys::open_url(app, &format!("https://t.me/{bot}?start=webauth_{token}"));
    let until = Instant::now() + Duration::from_secs(d.get("expires_in").and_then(Value::as_u64).unwrap_or(300));
    while Instant::now() < until && !TG_CANCEL.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let p = raw("/cabinet/auth/deeplink/poll", Method::POST, Some(&json!({"token": token})), None).await?;
        if p.status == StatusCode::OK { return Ok(set_auth(&p.val())); }
        if p.status == StatusCode::GONE { break; }
    }
    Err(if TG_CANCEL.load(Ordering::SeqCst) { "Отменено".into() } else { "Время ожидания истекло, попробуйте ещё раз".into() })
}
pub async fn me() -> Result<Value, String> {
    for p in ["/cabinet/auth/me", "/cabinet/balance"] {
        match authed(p, Method::GET, None).await {
            Ok(r) if r.ok() => {
                let d = r.val();
                let mut g = SESSION.lock().unwrap();
                if let Some(s) = g.as_mut() {
                    let mut u = s.get("user").cloned().filter(Value::is_object).unwrap_or(json!({}));
                    if let (Some(uo), Some(dobj)) = (u.as_object_mut(), d.as_object()) { for (k, v) in dobj { uo.insert(k.clone(), v.clone()); } }
                    s["user"] = u;
                }
                drop(g); save();
                return Ok(user().unwrap_or(Value::Null));
            }
            Err(e) if e == "AUTH" => return Err(e),
            _ => {}
        }
    }
    Ok(user().unwrap_or(Value::Null))
}
pub async fn logout() {
    if let Some(rt) = tok("refresh") {
        let _ = authed("/cabinet/auth/logout", Method::POST, Some(&json!({"refresh_token": rt}))).await;
    }
    *SESSION.lock().unwrap() = None;
    save();
}

pub async fn auth_opts() -> Value {
    async fn get(p: &str) -> Value { match raw(p, Method::GET, None, None).await { Ok(r) if r.ok() => r.val(), _ => Value::Null } }
    let (pr, tw, em) = tokio::join!(get("/cabinet/auth/oauth/providers"), get("/cabinet/branding/telegram-widget"), get("/cabinet/branding/email-auth"));
    log("auth", format!("способы входа: oauth={pr} telegram={tw} email={em}").chars().take(600).collect::<String>());
    let mut o = json!({"email": true, "reg": true, "telegram": false, "oauth": []});
    if let Some(a) = pr.get("providers").and_then(Value::as_array) {
        o["oauth"] = json!(a.iter().filter_map(|x| {
            let n = x.get("name").and_then(Value::as_str)?;
            Some(json!({"name": n, "title": x.get("display_name").and_then(Value::as_str).unwrap_or(n)}))
        }).collect::<Vec<_>>());
    }
    if tw.is_object() && tw.get("enabled") != Some(&json!(false))
        && (["bot_username", "bot_name", "oidc_client_id"].iter().any(|k| tw.get(*k).map(|v| !v.is_null() && v != "").unwrap_or(false))
            || tw.get("oidc_enabled") == Some(&json!(true)) || tw.get("enabled") == Some(&json!(true))) {
        o["telegram"] = json!(true);
    }
    if let Some(v) = ["enabled", "email_auth_enabled", "email_enabled"].iter().find_map(|k| em.get(*k).and_then(Value::as_bool)) {
        o["email"] = json!(v);
        o["reg"] = json!(v);
    }
    o
}

// ---------- устройства, баланс, продление ----------
pub async fn devices() -> Result<Value, String> {
    let d = jcall(&format!("/cabinet/subscription/devices{}", sq()), Method::GET, None).await?;
    let arr = d.as_array().cloned().or_else(|| ["devices", "items", "data"].iter().find_map(|k| d.get(*k).and_then(Value::as_array).cloned())).unwrap_or_default();
    let mine = store::hwid();
    let s = |x: &Value, ks: &[&str]| ks.iter().find_map(|k| x.get(*k).and_then(|v| if v.is_string() { v.as_str().map(String::from) } else if v.is_number() { Some(v.to_string()) } else { None })).unwrap_or_default();
    let list: Vec<Value> = arr.iter().map(|x| {
        let h = s(x, &["hwid", "hwid_id", "id"]);
        json!({"hwid": h, "platform": s(x, &["platform", "device_os"]), "model": s(x, &["device_model", "model", "name"]), "created": s(x, &["created_at", "createdAt"]), "self": h.to_lowercase() == mine})
    }).filter(|x| x["hwid"] != "").collect();
    let n = d.get("total").filter(|v| v.is_number()).or_else(|| d.get("connected").filter(|v| v.is_number())).cloned().unwrap_or(json!(list.len()));
    let limit = d.get("device_limit").filter(|v| !v.is_null()).or_else(|| d.get("limit").filter(|v| !v.is_null())).cloned().unwrap_or(Value::Null);
    Ok(json!({"list": list, "count": n, "limit": limit}))
}

fn norm_sub(x: &Value) -> Value {
    let id = x.get("id").filter(|v| !v.is_null()).or_else(|| x.get("subscription_id")).map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string())).unwrap_or_default();
    let name = x.get("tariff_name").or_else(|| x.get("name")).and_then(Value::as_str)
        .or_else(|| x.get("tariff").and_then(|t| t.get("name")).and_then(Value::as_str)).unwrap_or("Подписка");
    json!({"id": id, "name": name, "days": x.get("days_left").cloned().unwrap_or(Value::Null), "status": x.get("status").and_then(Value::as_str).unwrap_or(""), "trial": x.get("is_trial").and_then(Value::as_bool).unwrap_or(false)})
}
pub async fn list_subs() -> Result<Value, String> {
    for p in ["/cabinet/subscriptions", "/cabinet/subscription/list"] {
        match authed(p, Method::GET, None).await {
            Ok(r) if r.ok() => {
                let d = r.val();
                let a = d.as_array().cloned().or_else(|| ["subscriptions", "items", "data"].iter().find_map(|k| d.get(*k).and_then(Value::as_array).cloned())).unwrap_or_default();
                let list: Vec<Value> = a.iter().map(norm_sub).filter(|x| x["id"] != "").collect();
                if !list.is_empty() { return Ok(json!(list)); }
            }
            Ok(r) => log("sub", format!("{p} → {}", r.status.as_u16())),
            Err(e) if e == "AUTH" => return Err(e),
            Err(_) => {}
        }
    }
    Ok(json!([]))
}

pub async fn topup(app: &tauri::AppHandle, o: Value) -> Result<Value, String> {
    let mut b = json!({"amount_kopeks": o["amount_kopeks"], "payment_method": o["payment_method"]});
    if let Some(x) = o.get("payment_option").filter(|v| !v.is_null() && *v != "") { b["payment_option"] = x.clone(); }
    let d = jcall("/cabinet/balance/topup", Method::POST, Some(b)).await?;
    if let Some(u) = d.get("payment_url").and_then(Value::as_str).filter(|u| u.starts_with("https://")) { crate::sys::open_url(app, u); }
    Ok(d)
}
