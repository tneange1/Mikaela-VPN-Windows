//! Вход через кабинет (Google, Discord и др.): окно кабинета, нужная кнопка нажимается сама, после входа
//! токены забираются из хранилища страницы и передаются приложению через служебный адрес (наружу он не уходит).
use crate::api;
use serde_json::Value;
use std::sync::Mutex;
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};
use tokio::sync::oneshot;

const CB_HOST: &str = "mikaela-login.invalid";
static DONE: Mutex<Option<oneshot::Sender<Result<(String, String), String>>>> = Mutex::new(None);

fn scan_js() -> String {
    format!(r#"(function(){{
  if(location.host==='{cab}'&&!sessionStorage.__mk){{try{{sessionStorage.__mk=1;localStorage.clear()}}catch(e){{}}}}
  var sent=false;
  function scan(){{var a,r;var w=function(o){{if(!o||typeof o!=='object')return;for(var k in o){{var v=o[k];if(typeof v==='string'){{if(/access.?token/i.test(k)&&v.indexOf('eyJ')===0)a=v;if(/refresh.?token/i.test(k)&&v)r=v}}else w(v)}}}};
    [localStorage,sessionStorage].forEach(function(st){{for(var i=0;i<st.length;i++){{var k=st.key(i),v=st.getItem(k);if(/access.?token/i.test(k)&&v&&v.indexOf('eyJ')===0)a=v;if(/refresh.?token/i.test(k)&&v)r=v;try{{w(JSON.parse(v))}}catch(e){{}}}}}});
    return a&&r?{{a:a,r:r}}:null}}
  if(location.host!=='{cab}')return;
  setInterval(function(){{if(sent)return;var t=scan();if(t){{sent=true;location.href='https://{cb}/#'+encodeURIComponent(JSON.stringify(t))}}}},1200);
}})();"#, cab = cab_host(), cb = CB_HOST)
}

fn click_js(name: &str, title: &str) -> String {
    let t = serde_json::to_string(&[title.to_lowercase(), name.to_lowercase()]).unwrap();
    format!(r#"(function(){{var T={t};var n=0;var iv=setInterval(function(){{n++;var es=document.querySelectorAll('button,a,[role=button]');
for(var i=0;i<es.length;i++){{var e=es[i],x=(e.textContent||'').trim().toLowerCase(),al=((e.getAttribute('aria-label')||'')+' '+(e.getAttribute('title')||'')).toLowerCase();
for(var j=0;j<T.length;j++){{var s=T[j];if(s&&(x===s||x==='войти через '+s||al.indexOf(s)>=0||(x.length<30&&x.indexOf(s)>=0))){{clearInterval(iv);e.click();return}}}}}}
if(n>40)clearInterval(iv)}},400)}})();"#)
}

fn cab_host() -> String { url::Url::parse(api::CABINET).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or_default() }

pub async fn web_login(app: tauri::AppHandle, p: Value) -> Result<Value, String> {
    let prov = p.as_str().filter(|s| !s.is_empty() && *s != "tg").map(String::from);
    let mut title = prov.clone().unwrap_or_default();
    if let Some(pv) = &prov {
        let o = api::auth_opts().await;
        if let Some(f) = o["oauth"].as_array().into_iter().flatten().find(|x| x["name"] == pv.as_str()) { title = f["title"].as_str().unwrap_or(pv).into(); }
    }
    if let Some(w) = app.get_webview_window("login") { let _ = w.close(); }
    let (tx, rx) = oneshot::channel();
    *DONE.lock().unwrap() = Some(tx);
    let url = format!("{}/login", api::CABINET.trim_end_matches('/'));
    let host = cab_host();
    let (prov2, title2, host2) = (prov.clone(), title.clone(), host.clone());
    let shown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(prov.is_none()));
    let (sh1, sh2) = (shown.clone(), shown.clone());
    let w = WebviewWindowBuilder::new(&app, "login", WebviewUrl::External(url.parse().unwrap()))
        .title(if prov.is_some() { format!("Вход через {title}") } else { "Вход через кабинет".into() })
        .inner_size(520.0, 780.0)
        .visible(prov.is_none())
        .initialization_script(&scan_js())
        .on_navigation(move |u| {
            if u.host_str() == Some(CB_HOST) {
                let frag = u.fragment().unwrap_or("");
                let s = url::form_urlencoded::parse(format!("x={frag}").as_bytes()).next().map(|(_, v)| v.to_string()).unwrap_or_default();
                let v: Value = serde_json::from_str(&s).unwrap_or(Value::Null);
                if let (Some(a), Some(r)) = (v["a"].as_str(), v["r"].as_str()) {
                    if let Some(tx) = DONE.lock().unwrap().take() { let _ = tx.send(Ok((a.into(), r.into()))); }
                }
                return false;
            }
            // ушли на страницу провайдера — показываем окно
            if u.host_str() != Some(host2.as_str()) { sh1.store(true, std::sync::atomic::Ordering::SeqCst); }
            true
        })
        .on_page_load(move |w, pl| {
            if pl.event() != tauri::webview::PageLoadEvent::Finished { return; }
            let u = pl.url();
            if sh2.load(std::sync::atomic::Ordering::SeqCst) { let _ = w.show(); let _ = w.set_focus(); }
            if let Some(pv) = &prov2 {
                if u.host_str() == Some(host.as_str()) && !u.path().contains("/auth/oauth/callback") { let _ = w.eval(&click_js(pv, &title2)); }
            }
        })
        .build().map_err(|e| e.to_string())?;
    let w2 = w.clone();
    w.on_window_event(move |e| {
        if let tauri::WindowEvent::Destroyed = e {
            if let Some(tx) = DONE.lock().unwrap().take() { let _ = tx.send(Err("Окно входа закрыто".into())); }
        }
    });
    // кнопку провайдера не нашли за 15 секунд — показываем кабинет, пусть выберут сами
    tauri::async_runtime::spawn(async move { tokio::time::sleep(std::time::Duration::from_secs(15)).await; let _ = w2.show(); });
    let r = rx.await.map_err(|_| "Окно входа закрыто".to_string())?;
    if let Some(w) = app.get_webview_window("login") { let _ = w.close(); }
    let (a, rt) = r?;
    api::set_tokens(&a, &rt);
    api::me().await
}
