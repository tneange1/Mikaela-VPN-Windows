//! Подписка: Xray JSON, который отдаёт панель Remnawave (массив конфигов, как в Happ).
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

const BAD: [&str; 5] = ["0.0.0.0", "127.0.0.1", "localhost", "::", "::1"];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Host {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub tag: String,
    pub cfg: Value,
    pub desc: String,
    pub udp: bool,
    pub auto: bool,
    pub count: usize,
    pub hosts: Vec<Host>,
    pub proto: String,
    pub net: String,
    pub sec: String,
}

/// Текст ответа панели → список конфигов. Ошибка — человекочитаемая причина.
pub fn parse(text: &str) -> Result<Vec<Value>, String> {
    let v: Value = serde_json::from_str(text.trim()).map_err(|_| "ответ не JSON".to_string())?;
    let arr = match v {
        Value::Array(a) => a,
        Value::Object(ref o) if o.get("outbounds").map(Value::is_array).unwrap_or(false) => vec![v],
        _ => return Err("JSON без конфигов".into()),
    };
    if arr.is_empty() { return Err("JSON без конфигов".into()); }
    Ok(arr)
}

pub fn is_proxy(o: &Value) -> bool {
    match o.get("protocol").and_then(Value::as_str) {
        Some(p) if !p.is_empty() => !matches!(p, "freedom" | "blackhole" | "dns" | "loopback"),
        _ => false,
    }
}

fn server_obj(o: &Value) -> Option<&Value> {
    let s = o.get("settings")?;
    s.get("vnext").and_then(|a| a.get(0))
        .or_else(|| s.get("servers").and_then(|a| a.get(0)))
        .or(Some(s))
}

pub fn host_of(o: &Value) -> Option<Host> {
    let v = server_obj(o)?;
    let a = v.get("address")?.as_str()?;
    if a.is_empty() { return None; }
    let port = v.get("port").and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|s| s.parse().ok()))).unwrap_or(443);
    Some(Host { host: a.to_string(), port: port as u16 })
}

/// Узлы конфига: если есть балансировщик — только его узлы (по префиксам selector).
pub fn nodes(cfg: &Value) -> Vec<&Value> {
    let outs: Vec<&Value> = cfg.get("outbounds").and_then(Value::as_array).map(|a| a.iter().filter(|o| is_proxy(o)).collect()).unwrap_or_default();
    if let Some(sel) = balancer(cfg).and_then(|b| b.get("selector")).and_then(Value::as_array) {
        let pre: Vec<&str> = sel.iter().filter_map(Value::as_str).collect();
        let m: Vec<&Value> = outs.iter().copied().filter(|o| {
            let t = o.get("tag").and_then(Value::as_str).unwrap_or("");
            pre.iter().any(|p| t.starts_with(p))
        }).collect();
        if !m.is_empty() { return m; }
    }
    outs
}

fn balancer(cfg: &Value) -> Option<&Value> {
    cfg.get("routing")?.get("balancers")?.get(0)
}

/// Адреса всех прокси-узлов конфига (для DNS и исключения из TUN).
pub fn hosts_of(cfg: &Value) -> Vec<String> {
    let mut seen = HashSet::new();
    cfg.get("outbounds").and_then(Value::as_array).into_iter().flatten()
        .filter(|o| is_proxy(o)).filter_map(host_of).map(|h| h.host)
        .filter(|h| seen.insert(h.clone())).collect()
}

/// Описание сервера из meta панели (бывает в base64).
pub fn parse_desc(cfg: &Value) -> String {
    let m = cfg.get("meta");
    let v = m.and_then(|m| m.get("serverDescription").or_else(|| m.get("server_description")).or_else(|| m.get("description")))
        .or_else(|| cfg.get("serverDescription"))
        .and_then(Value::as_str).unwrap_or("");
    if v.is_empty() { return String::new(); }
    let b64 = v.len() >= 8 && v.len() % 4 == 0 && v.trim_end_matches('=').chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/') && v.len() - v.trim_end_matches('=').len() <= 2;
    if b64 {
        if let Ok(d) = base64::engine::general_purpose::STANDARD.decode(v) {
            if let Ok(s) = String::from_utf8(d) {
                if !s.is_empty() && s.chars().all(|c| !c.is_control() || c.is_whitespace()) {
                    return s.chars().take(80).collect();
                }
            }
        }
    }
    v.chars().take(80).collect()
}

/// Список серверов из конфигов. Второе значение — сколько было заглушек (лимит устройств и т.п.).
pub fn build_entries(arr: &[Value]) -> (Vec<Entry>, usize) {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut ph = 0;
    for cfg in arr {
        let subj = nodes(cfg);
        if subj.is_empty() { continue; }
        let hosts: Vec<Host> = subj.iter().filter_map(|o| host_of(o)).collect();
        if hosts.is_empty() || hosts.iter().all(|h| BAD.contains(&h.host.as_str())) { ph += 1; continue; }
        let name = cfg.get("remarks").or_else(|| cfg.get("ps")).and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("server");
        let mut t = name.to_string();
        let mut i = 2;
        while seen.contains(&t) { t = format!("{name} {i}"); i += 1; }
        seen.insert(t.clone());
        let first = subj[0];
        let ss = first.get("streamSettings").cloned().unwrap_or(json!({}));
        let proto = first.get("protocol").and_then(Value::as_str).unwrap_or("").to_string();
        let net = ss.get("network").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("tcp").to_string();
        let sec = ss.get("security").and_then(Value::as_str).filter(|s| !s.is_empty() && *s != "none").unwrap_or("").to_uppercase();
        let udp = format!("{proto} {net}").to_lowercase().contains("hysteria");
        out.push(Entry {
            tag: t, desc: parse_desc(cfg), udp, auto: balancer(cfg).is_some() && subj.len() > 1, count: subj.len(),
            hosts: hosts.into_iter().filter(|h| !BAD.contains(&h.host.as_str())).collect(),
            proto: proto.to_uppercase(), net: net.to_uppercase(), sec, cfg: cfg.clone(),
        });
    }
    (out, ph)
}

/// Подставить IP сервера, сохранив SNI/host (DNS не нужен в момент подключения).
fn pin_address(o: &mut Value, ips: &HashMap<String, String>) {
    let h = match host_of(o) { Some(h) => h.host, None => return };
    let ip = match ips.get(&h) { Some(ip) if *ip != h => ip.clone(), _ => return };
    let obj = match o.as_object_mut() { Some(x) => x, None => return };
    let ss = obj.entry("streamSettings").or_insert_with(|| json!({}));
    if let Some(ss) = ss.as_object_mut() {
        let sec = ss.get("security").and_then(Value::as_str).unwrap_or("").to_string();
        let key = match sec.as_str() { "tls" => Some("tlsSettings"), "reality" => Some("realitySettings"), _ => None };
        if let Some(k) = key {
            let t = ss.entry(k).or_insert_with(|| json!({}));
            if t.get("serverName").and_then(Value::as_str).unwrap_or("").is_empty() { t["serverName"] = json!(h); }
        }
        if let Some(x) = ss.get_mut("xhttpSettings") {
            if x.get("host").and_then(Value::as_str).unwrap_or("").is_empty() { x["host"] = json!(h); }
        }
        if let Some(w) = ss.get_mut("wsSettings") {
            let has = !w.get("host").and_then(Value::as_str).unwrap_or("").is_empty() || w.get("headers").and_then(|x| x.get("Host")).is_some();
            if !has { w["host"] = json!(h); }
        }
    }
    let settings = match obj.get_mut("settings") { Some(s) => s, None => return };
    let target = if settings.get("vnext").and_then(|a| a.get(0)).is_some() { &mut settings["vnext"][0] }
        else if settings.get("servers").and_then(|a| a.get(0)).is_some() { &mut settings["servers"][0] }
        else { settings };
    target["address"] = json!(ip);
}

/// Конфиг Xray для одного сервера: SOCKS на 127.0.0.1:port, адреса закреплены по IP.
pub fn xray_config(cfg: &Value, level: &str, ips: &HashMap<String, String>, port: u16) -> Value {
    let mut c = cfg.clone();
    if let Some(o) = c.as_object_mut() {
        for k in ["meta", "remarks", "remnawave"] { o.remove(k); }
        if let Some(Value::Array(outs)) = o.get_mut("outbounds") {
            for ob in outs.iter_mut() { if is_proxy(ob) { pin_address(ob, ips); } }
        }
        o.insert("inbounds".into(), json!([{
            "tag": "socks", "listen": "127.0.0.1", "port": port, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": true, "ip": "127.0.0.1"},
            // routeOnly: адрес назначения не подменяется доменом
            "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}
        }]));
        let mut l = Map::new();
        l.insert("loglevel".into(), json!(level));
        o.insert("log".into(), Value::Object(l));
    }
    c
}

/// Короткая подпись списка (меняется, когда меняются серверы).
pub fn signature(es: &[Entry]) -> String {
    let s: Vec<String> = es.iter().map(|e| format!("{}|{}", e.tag, e.hosts.iter().map(|h| h.host.as_str()).collect::<Vec<_>>().join(","))).collect();
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.join(";").bytes() { h ^= b as u64; h = h.wrapping_mul(0x100000001b3); }
    format!("{:010x}", h & 0xff_ffff_ffff)
}

#[cfg(test)]
mod t {
    use super::*;
    fn sample() -> Vec<Value> {
        parse(r#"[
          {"remarks":"🇩🇪 Германия","meta":{"serverDescription":"0J/RgNC40LLQtdGC"},"outbounds":[
            {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"de.example.com","port":443}]},
             "streamSettings":{"network":"tcp","security":"reality","realitySettings":{}}},
            {"tag":"direct","protocol":"freedom"}]},
          {"remarks":"Авто","outbounds":[
            {"tag":"n-1","protocol":"vless","settings":{"vnext":[{"address":"1.1.1.1","port":443}]}},
            {"tag":"n-2","protocol":"vless","settings":{"vnext":[{"address":"2.2.2.2","port":8443}]}},
            {"tag":"x","protocol":"vless","settings":{"vnext":[{"address":"9.9.9.9","port":1}]}}],
           "routing":{"balancers":[{"selector":["n-"]}]}},
          {"remarks":"stub","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"0.0.0.0","port":1}]}}]},
          {"remarks":"🇩🇪 Германия","outbounds":[{"protocol":"hysteria2","settings":{"servers":[{"address":"h.x","port":"443"}]}}]}
        ]"#).unwrap()
    }
    #[test]
    fn entries() {
        let (e, ph) = build_entries(&sample());
        assert_eq!(ph, 1);
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].desc, "Привет");
        assert_eq!(e[0].sec, "REALITY");
        assert!(e[1].auto && e[1].count == 2 && e[1].hosts.len() == 2);
        assert_eq!(e[2].tag, "🇩🇪 Германия 2");
        assert!(e[2].udp);
        assert_eq!(e[2].hosts[0].port, 443);
    }
    #[test]
    fn pin() {
        let (e, _) = build_entries(&sample());
        let ips = HashMap::from([("de.example.com".to_string(), "5.6.7.8".to_string())]);
        let c = xray_config(&e[0].cfg, "warning", &ips, 10870);
        assert_eq!(c["outbounds"][0]["settings"]["vnext"][0]["address"], "5.6.7.8");
        assert_eq!(c["outbounds"][0]["streamSettings"]["realitySettings"]["serverName"], "de.example.com");
        assert_eq!(c["inbounds"][0]["port"], 10870);
        assert!(c.get("meta").is_none());
    }
}
