//! Mikaela VPN — десктоп-клиент (Windows, Linux). Интерфейс — веб-страница, вся логика — Rust.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod api;
mod engine;
mod log;
mod login;
mod rpc;
mod store;
mod sys;
mod update;

use crate::log::log;
use reqwest::Method;
use serde_json::{json, Value};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

fn a(args: &[Value], i: usize) -> Value { args.get(i).cloned().unwrap_or(Value::Null) }
fn s(args: &[Value], i: usize) -> String { a(args, i).as_str().map(String::from).unwrap_or_else(|| { let v = a(args, i); if v.is_null() { String::new() } else { v.to_string() } }) }

/// Все вызовы интерфейса (window.vpn.*) идут сюда: имя + аргументы.
#[tauri::command]
async fn call(app: AppHandle, c: String, a: Vec<Value>) -> Result<Value, String> {
    let r = dispatch(&app, &c, &a).await;
    if let Err(e) = &r { if e != "AUTH" { log("api", format!("{c}: {e}")); } }
    r
}

async fn dispatch(app: &AppHandle, c: &str, args: &[Value]) -> Result<Value, String> {
    use api::{jcall, sq, sq2};
    Ok(match c {
        "os" => json!({"os": sys::OS_NAME, "ks": sys::KS_SUPPORTED}),
        "session" => api::user().unwrap_or(Value::Null),
        "login" => api::login(s(args, 0), s(args, 1)).await?,
        "register" => api::register(s(args, 0), s(args, 1), s(args, 2)).await?,
        "forgot" => api::forgot(s(args, 0)).await?,
        "tg" => api::tg_login(app).await?,
        "tgcancel" => { api::TG_CANCEL.store(true, std::sync::atomic::Ordering::SeqCst); Value::Null }
        "weblogin" => login::web_login(app.clone(), a(args, 0)).await?,
        "me" => api::me().await?,
        "logout" => {
            { let _g = engine::SERIAL.lock().await; engine::stop_all("выход").await; }
            api::logout().await;
            Value::Null
        }
        "sub" => engine::get_sub().await?,
        "connect" => {
            let _g = engine::SERIAL.lock().await;
            *engine::OP.lock().unwrap() = "connect";
            let r = engine::connect(a(args, 0)).await;
            *engine::OP.lock().unwrap() = "";
            r?
        }
        "disconnect" => { let _g = engine::SERIAL.lock().await; engine::stop_all("по кнопке").await; Value::Null }
        "status" => engine::status(),
        "servers" => engine::servers(a(args, 0).get("force").and_then(Value::as_bool).unwrap_or(false)).await?,
        "pingmany" => engine::ping_many(serde_json::from_value(a(args, 0)).unwrap_or_default()).await,
        "pick" => { let _g = engine::SERIAL.lock().await; engine::pick(s(args, 0)).await? }
        "devices" => api::devices().await?,
        "deviceprice" => {
            let n = a(args, 0).as_u64().or_else(|| s(args, 0).parse().ok()).unwrap_or(1).max(1);
            let d = jcall(&format!("/cabinet/subscription/devices/price?devices={n}{}", sq2()), Method::GET, None).await?;
            log("dev", format!("цена устройств: {}", d.to_string().chars().take(500).collect::<String>()));
            d
        }
        "devicebuy" => {
            let n = a(args, 0).as_u64().or_else(|| s(args, 0).parse().ok()).unwrap_or(1).max(1);
            jcall(&format!("/cabinet/subscription/devices/purchase{}", sq()), Method::POST, Some(json!({"devices": n}))).await?
        }
        "deldevice" => jcall(&format!("/cabinet/subscription/devices/{}{}", api::enc(&s(args, 0)), sq()), Method::DELETE, None).await?,
        "resetdevices" => jcall(&format!("/cabinet/subscription/devices{}", sq()), Method::DELETE, None).await?,
        "hwid" => json!(store::hwid()),
        "methods" => jcall("/cabinet/balance/payment-methods", Method::GET, None).await?,
        "topup" => api::topup(app, a(args, 0)).await?,
        "renewoptions" => {
            let d = jcall(&format!("/cabinet/subscription/renewal-options{}", sq()), Method::GET, None).await?;
            log("renew", format!("варианты продления: {}", d.to_string().chars().take(700).collect::<String>()));
            d
        }
        "renew" => jcall(&format!("/cabinet/subscription/renew{}", sq()), Method::POST, Some(json!({"period_days": a(args, 0)}))).await?,
        "cabinet" => { sys::open_url(app, api::CABINET); Value::Null }
        "subs" => api::list_subs().await?,
        "setsub" => json!(engine::set_sub(s(args, 0))),
        "setrpc" => { rpc::set(a(args, 0).as_bool().unwrap_or(false)); json!(true) }
        "rpcinfo" => rpc::info(),
        "authopts" => api::auth_opts().await,
        "routeget" => json!({"rules": engine::rules()}),
        "routeset" => engine::save_rules(&a(args, 0)),
        "pickexe" => {
            use tauri_plugin_dialog::DialogExt;
            let mut d = app.dialog().file().set_title("Выберите программу");
            if cfg!(windows) { d = d.add_filter("Программы", &["exe"]); }
            let (tx, rx) = tokio::sync::oneshot::channel();
            d.pick_file(move |f| { let _ = tx.send(f); });
            let f = rx.await.ok().flatten();
            if let Some(w) = app.get_webview_window("main") { let _ = w.show(); let _ = w.set_focus(); }
            match f.and_then(|f| f.into_path().ok()) {
                Some(p) => json!({"name": p.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default(), "path": p.to_string_lossy()}),
                None => Value::Null,
            }
        }
        "icon" => Value::Null,
        "logs" => json!({"text": log::text()}),
        "clearlogs" => { log::clear(); json!({}) }
        "netapps" => tokio::task::spawn_blocking(sys::net_apps).await.unwrap_or(json!([])),
        "procs" => tokio::task::spawn_blocking(sys::procs).await.unwrap_or(json!([])),
        "modeget" => json!({"mode": engine::mode()}),
        "modeset" => {
            let m = if s(args, 0) == "proxy" { "proxy" } else { "tun" };
            store::set_setting("mode", json!(m));
            log("app", format!("режим работы: {m}"));
            json!({"mode": m})
        }
        "ksget" => json!({"on": store::settings().get("ks").and_then(Value::as_bool).unwrap_or(false), "active": sys::ks_active(), "supported": sys::KS_SUPPORTED}),
        "ksset" => {
            if !sys::KS_SUPPORTED { return Err("Kill Switch пока доступен только в Windows".into()); }
            let v = a(args, 0).as_bool().unwrap_or(false);
            store::set_setting("ks", json!(v));
            if !v { sys::ks_off(false); }
            json!({"on": v})
        }
        "autoget" => { let mut v = tokio::task::spawn_blocking(sys::auto_get).await.unwrap_or(json!({})); v["packaged"] = json!(!cfg!(debug_assertions)); v }
        "autoset" => {
            let (on, min) = (a(args, 0).as_bool().unwrap_or(false), a(args, 1).as_bool().unwrap_or(false));
            tokio::task::spawn_blocking(move || sys::auto_set(on, min)).await.map_err(|e| e.to_string())??
        }
        "updinfo" => update::info(),
        "updcheck" => { update::check().await; update::info() }
        "updinstall" => { update::install(app)?; json!({}) }
        "chset" => update::set_channel(&s(args, 0)),
        "diag" => json!(true),
        _ => return Err(format!("неизвестная команда {c}")),
    })
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") { let _ = w.unminimize(); let _ = w.show(); let _ = w.set_focus(); }
}

fn tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Открыть Mikaela VPN", true, None::<&str>)?;
    let st = MenuItem::with_id(app, "st", "Статус: отключено", false, None::<&str>)?;
    let off = MenuItem::with_id(app, "off", "Отключить", false, None::<&str>)?;
    let qi = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&open, &st, &off, &sep, &qi])?;
    let icon = app.default_window_icon().cloned().ok_or(tauri::Error::InvalidIcon(std::io::Error::other("icon")))?;
    let t = TrayIconBuilder::with_id("main").icon(icon).menu(&menu).tooltip("Mikaela VPN — отключено").show_menu_on_left_click(false)
        .on_menu_event(|app, e| match e.id.as_ref() {
            "open" => show_main(app),
            "off" => { tauri::async_runtime::spawn(async { let _g = engine::SERIAL.lock().await; engine::stop_all("по кнопке").await; }); }
            "quit" => { quit(app); }
            _ => {}
        })
        .on_tray_icon_event(|t, e| { if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e { show_main(t.app_handle()); } })
        .build(app)?;
    let (st2, off2) = (st.clone(), off.clone());
    tauri::async_runtime::spawn(async move {
        let mut last = None;
        loop {
            let on = engine::running();
            if last != Some(on) {
                let _ = st2.set_text(if on { "Статус: подключено" } else { "Статус: отключено" });
                let _ = off2.set_enabled(on);
                let _ = t.set_tooltip(Some(if on { "Mikaela VPN — подключено" } else { "Mikaela VPN — отключено" }));
                rpc::update();
                last = Some(on);
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });
    Ok(())
}

fn quit(app: &AppHandle) {
    engine::kill_now();
    sys::proxy_off();
    sys::ks_off(false);
    app.exit(0);
}

fn main() {
    let hidden = std::env::args().any(|x| x == "--hidden");
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| show_main(app)))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![call])
        .setup(move |app| {
            let h = app.handle().clone();
            let _ = engine::RES_DIR.set(app.path().resource_dir().unwrap_or_default());
            api::load();
            engine::load_disk();
            sys::proxy_off_sync();
            engine::kill_orphans();
            if store::file("ks-active").exists() { sys::ks_off(true); }
            log("app", format!("запуск Mikaela VPN {} ({}), bin: {}", update::version(), sys::OS_NAME, engine::bin_dir().display()));
            engine::start_watchdog();
            update::start_loop();
            if let Err(e) = tray(&h) { log("app", format!("трей не создан: {e}")); }
            if let Some(w) = app.get_webview_window("main") {
                if !hidden { let _ = w.show(); }
                let w2 = w.clone();
                w.on_window_event(move |e| { if let tauri::WindowEvent::CloseRequested { api, .. } = e { api.prevent_close(); let _ = w2.hide(); } });
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("tauri")
        .run(|app, e| {
            if let tauri::RunEvent::ExitRequested { api, code, .. } = &e {
                if code.is_none() { api.prevent_exit(); }
            }
            if let tauri::RunEvent::Exit = e { engine::kill_now(); sys::proxy_off(); sys::ks_off(false); let _ = app; }
        });
}
