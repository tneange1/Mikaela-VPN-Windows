//! Сессия VPN: процессы Xray (основной + по одному на каждый сервер из правил «на сервер», все — SOCKS на localhost)
//! и конфиг sing-box (TUN или системный прокси) с правилами по приложениям и доменам.
use crate::route::{domain_suffix, Platform, Rule};
use crate::sub::{hosts_of, xray_config, Entry};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Opts {
    pub platform: Platform,
    /// "tun" или "proxy" (только десктоп: sing-box слушает 127.0.0.1:proxy_port)
    #[serde(default = "tun")]
    pub mode: String,
    /// уровень логов Xray: warning / info / debug
    #[serde(default = "warning")]
    pub level: String,
    pub xray_port: u16,
    pub pre_port: u16,
    #[serde(default)]
    pub proxy_port: u16,
    /// IP серверов, которые не заворачиваются в TUN (пинг идёт напрямую)
    #[serde(default)]
    pub exclude: Vec<String>,
}
fn tun() -> String { "tun".into() }
fn warning() -> String { "warning".into() }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XrayProc {
    pub port: u16,
    /// тег сервера из подписки
    pub server: String,
    pub cfg: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    pub xray: Vec<XrayProc>,
    pub singbox: Value,
    /// серверы из правил, которых нет в подписке (их трафик блокируется)
    pub missing: Vec<String>,
}

fn socks(tag: &str, port: u16) -> Value {
    json!({"type": "socks", "tag": tag, "server": "127.0.0.1", "server_port": port, "version": "5"})
}

/// Все адреса серверов в подписке (для DNS-кэша и исключения из TUN).
pub fn all_hosts(all: &[Entry]) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for e in all { for h in hosts_of(&e.cfg) { if !v.contains(&h) { v.push(h); } } }
    v
}

pub fn build(entry: &Entry, all: &[Entry], rules: &[Rule], ips: &HashMap<String, String>, o: &Opts) -> Session {
    let android = o.platform == Platform::Android;
    let app_key = if android { "package_name" } else { "process_name" };
    let mut xray = vec![XrayProc { port: o.xray_port, server: entry.tag.clone(), cfg: xray_config(&entry.cfg, &o.level, ips, o.xray_port) }];
    let mut outs = vec![socks("xray", o.xray_port), json!({"type": "direct", "tag": "direct"})];
    let mut rs: Vec<Value> = vec![json!({"action": "sniff"})];
    match o.platform {
        Platform::Windows => rs.push(json!({"process_name": ["xray.exe"], "outbound": "direct"})),
        Platform::Linux => rs.push(json!({"process_name": ["xray"], "outbound": "direct"})),
        Platform::Android => {}
    }
    rs.push(json!({"protocol": "dns", "action": "hijack-dns"}));
    // QUIC через SOCKS Xray работает плохо: отбиваем, браузеры сразу уходят на TCP
    rs.push(json!({"protocol": "quic", "action": "reject"}));
    rs.push(json!({"ip_is_private": true, "outbound": "direct"}));

    // «на сервер»: у каждого уникального сервера свой Xray; несколько серверов в правиле — группа urltest (живой с лучшим пингом)
    let mut ports: Vec<(String, u16)> = Vec::new();
    let mut groups: Vec<(Vec<String>, Vec<String>, Vec<String>)> = Vec::new(); // (серверы, приложения, домены)
    let mut missing: Vec<String> = Vec::new();
    for r in rules.iter().filter(|r| r.action == "server" && !r.servers.is_empty()) {
        let i = match groups.iter().position(|g| g.0 == r.servers) { Some(i) => i, None => { groups.push((r.servers.clone(), vec![], vec![])); groups.len() - 1 } };
        if r.kind == "app" {
            let g = &mut groups[i].1;
            g.push(r.value.clone());
            if o.platform == Platform::Windows && r.value.to_lowercase() != r.value { g.push(r.value.to_lowercase()); }
        } else { groups[i].2.push(domain_suffix(&r.value)); }
    }
    let mut gi = 0;
    for (servers, apps, doms) in &groups {
        let mut tags = Vec::new();
        for s in servers {
            let e = match all.iter().find(|e| &e.tag == s) { Some(e) => e, None => { if !missing.contains(s) { missing.push(s.clone()); } continue; } };
            let port = match ports.iter().find(|p| &p.0 == s) {
                Some(p) => p.1,
                None => {
                    let p = o.pre_port + ports.len() as u16;
                    ports.push((s.clone(), p));
                    xray.push(XrayProc { port: p, server: s.clone(), cfg: xray_config(&e.cfg, &o.level, ips, p) });
                    outs.push(socks(&format!("pre-{}", p - o.pre_port), p));
                    p
                }
            };
            tags.push(format!("pre-{}", port - o.pre_port));
        }
        let target = if tags.is_empty() { json!({"action": "reject"}) }
            else if tags.len() == 1 { json!({"outbound": tags[0]}) }
            else {
                let gt = format!("grp-{gi}");
                gi += 1;
                outs.push(json!({"type": "urltest", "tag": gt, "outbounds": tags, "url": "https://www.gstatic.com/generate_204",
                    "interval": "1m", "tolerance": 50, "interrupt_exist_connections": false}));
                json!({"outbound": gt})
            };
        // приложения и домены — разными правилами: в одном правиле sing-box требует совпадения обоих условий
        for (k, list) in [(app_key, apps), ("domain_suffix", doms)] {
            if list.is_empty() { continue; }
            let mut r = target.clone();
            r[k] = json!(dedup(list));
            rs.push(r);
        }
    }
    let mut dapps = Vec::new();
    for r in rules.iter().filter(|r| r.action != "server" && r.kind == "app") {
        dapps.push(r.value.clone());
        if o.platform == Platform::Windows && r.value.to_lowercase() != r.value { dapps.push(r.value.to_lowercase()); }
    }
    if !dapps.is_empty() { rs.push(json!({app_key: dedup(&dapps), "outbound": "direct"})); }
    let ddoms: Vec<String> = rules.iter().filter(|r| r.action != "server" && r.kind == "domain").map(|r| domain_suffix(&r.value)).collect();
    if !ddoms.is_empty() { rs.push(json!({"domain_suffix": dedup(&ddoms), "outbound": "direct"})); }

    let inbound = if o.mode == "proxy" && !android {
        json!({"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": o.proxy_port})
    } else if android {
        // приложение исключено из VPN: gvisor обязателен (mixed ломает TCP)
        json!({"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"], "auto_route": true, "stack": "gvisor", "mtu": 1500})
    } else {
        let mut t = json!({"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": true, "strict_route": true, "stack": "mixed"});
        if o.platform == Platform::Linux { t["interface_name"] = json!("mikaela0"); }
        let ex: Vec<String> = o.exclude.iter().filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok()).map(|ip| format!("{ip}/32")).collect();
        if !ex.is_empty() { t["route_exclude_address"] = json!(dedup(&ex)); }
        t
    };
    let sb_level = match o.level.as_str() { "debug" => "debug", "info" => "info", _ => "warn" };
    let singbox = json!({
        "log": {"level": sb_level, "timestamp": false},
        "dns": {"servers": [{"type": "tcp", "tag": "dns-remote", "server": "1.1.1.1", "detour": "xray"}], "final": "dns-remote", "strategy": "ipv4_only"},
        "inbounds": [inbound],
        "outbounds": outs,
        "route": {"rules": rs, "final": "xray", "auto_detect_interface": !android, "find_process": true}
    });
    Session { xray, singbox, missing }
}

fn dedup(v: &[String]) -> Vec<String> {
    let mut o: Vec<String> = Vec::new();
    for x in v { if !o.contains(x) { o.push(x.clone()); } }
    o
}

#[cfg(test)]
mod t {
    use super::*;
    use crate::sub::{build_entries, parse};
    fn ents() -> Vec<Entry> {
        build_entries(&parse(r#"[
          {"remarks":"A","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a.x","port":443}]}}]},
          {"remarks":"B","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"b.x","port":443}]}}]},
          {"remarks":"C","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"c.x","port":443}]}}]}]"#).unwrap()).0
    }
    fn rule(k: &str, v: &str, s: &[&str]) -> Rule {
        Rule { kind: k.into(), value: v.into(), action: if s.is_empty() { "direct".into() } else { "server".into() }, servers: s.iter().map(|x| x.to_string()).collect(), path: None }
    }
    #[test]
    fn android_session() {
        let e = ents();
        let rules = vec![rule("app", "org.tg", &["B"]), rule("domain", "yt.com", &["B", "C"]), rule("domain", ".рф", &[]), rule("app", "com.bank", &[]), rule("domain", "x.com", &["Z"])];
        let o = Opts { platform: Platform::Android, mode: "tun".into(), level: "warning".into(), xray_port: 10808, pre_port: 10810, proxy_port: 0, exclude: vec![] };
        let s = build(&e[0], &e, &rules, &HashMap::new(), &o);
        assert_eq!(s.xray.iter().map(|x| x.port).collect::<Vec<_>>(), vec![10808, 10810, 10811]);
        assert_eq!(s.missing, vec!["Z"]);
        let r = s.singbox["route"]["rules"].as_array().unwrap();
        assert!(r.iter().any(|x| x["package_name"] == json!(["org.tg"]) && x["outbound"] == "pre-0"));
        assert!(r.iter().any(|x| x["domain_suffix"] == json!(["yt.com"]) && x["outbound"] == "grp-0"));
        assert!(r.iter().any(|x| x["domain_suffix"] == json!(["x.com"]) && x["action"] == "reject"));
        assert!(r.iter().any(|x| x["domain_suffix"] == json!(["xn--p1ai"]) && x["outbound"] == "direct"));
        assert!(r.iter().any(|x| x["package_name"] == json!(["com.bank"]) && x["outbound"] == "direct"));
        assert_eq!(s.singbox["inbounds"][0]["stack"], "gvisor");
    }
    #[test]
    fn windows_session() {
        let e = ents();
        let o = Opts { platform: Platform::Windows, mode: "tun".into(), level: "info".into(), xray_port: 10870, pre_port: 10880, proxy_port: 10860, exclude: vec!["1.2.3.4".into(), "h".into()] };
        let s = build(&e[0], &e, &[rule("app", "Chrome.exe", &[])], &HashMap::new(), &o);
        let r = s.singbox["route"]["rules"].as_array().unwrap();
        assert!(r.iter().any(|x| x["process_name"] == json!(["Chrome.exe", "chrome.exe"])));
        assert_eq!(s.singbox["inbounds"][0]["route_exclude_address"], json!(["1.2.3.4/32"]));
        assert_eq!(s.singbox["log"]["level"], "info");
        let o2 = Opts { mode: "proxy".into(), ..o };
        assert_eq!(build(&e[0], &e, &[], &HashMap::new(), &o2).singbox["inbounds"][0]["listen_port"], 10860);
    }
}
