//! Пинг: время установления TCP-соединения с сервером (без VPN-туннеля).
use crate::sub::{Entry, Host};
use serde::Serialize;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Ping {
    /// мс; -1 — не отвечает; -2 — UDP-сервер (TCP-пинг не применим)
    pub ms: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub why: String,
}

fn addr(h: &Host, resolved: Option<&str>) -> Result<SocketAddr, String> {
    let host = resolved.unwrap_or(&h.host);
    if let Ok(ip) = host.parse::<std::net::IpAddr>() { return Ok(SocketAddr::new(ip, h.port)); }
    (host, h.port).to_socket_addrs().map_err(|_| "DNS не резолвит".to_string())?
        .find(|a| a.is_ipv4()).ok_or_else(|| "DNS не резолвит".to_string())
}

/// Один адрес. `resolved` — заранее найденный IP (если DNS уже сделан снаружи).
pub fn tcp(h: &Host, resolved: Option<&str>, timeout: Duration) -> Ping {
    let a = match addr(h, resolved) { Ok(a) => a, Err(e) => return Ping { ms: -1, why: e } };
    let t = Instant::now();
    match TcpStream::connect_timeout(&a, timeout) {
        Ok(_) => Ping { ms: t.elapsed().as_millis().max(1) as i32, why: String::new() },
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Ping { ms: -1, why: format!("TCP {a} не отвечает") },
        Err(e) => Ping { ms: -1, why: format!("TCP {:?}", e.kind()) },
    }
}

/// Сервер: лучший результат среди его узлов (узлы проверяются параллельно).
pub fn entry(e: &Entry, resolve: &(dyn Fn(&str) -> Option<String> + Sync), timeout: Duration) -> Ping {
    if e.udp { return Ping { ms: -2, why: String::new() }; }
    let rs: Vec<Ping> = std::thread::scope(|s| {
        let hs: Vec<_> = e.hosts.iter().map(|h| s.spawn(move || { let ip = resolve(&h.host); tcp(h, ip.as_deref(), timeout) })).collect();
        hs.into_iter().map(|j| j.join().unwrap_or(Ping { ms: -1, why: "ошибка".into() })).collect()
    });
    match rs.iter().filter(|r| r.ms >= 0).map(|r| r.ms).min() {
        Some(ms) => Ping { ms, why: String::new() },
        None => {
            let mut w: Vec<String> = Vec::new();
            for r in rs { if !w.contains(&r.why) { w.push(r.why); } }
            Ping { ms: -1, why: w.join(" / ") }
        }
    }
}

/// Все серверы параллельно → результаты в том же порядке.
pub fn many(es: &[Entry], timeout: Duration) -> Vec<Ping> {
    let none = |_: &str| None;
    std::thread::scope(|s| {
        let hs: Vec<_> = es.iter().map(|e| s.spawn(move || entry(e, &none, timeout))).collect();
        hs.into_iter().map(|j| j.join().unwrap_or(Ping { ms: -1, why: "ошибка".into() })).collect()
    })
}

#[cfg(test)]
mod t {
    use super::*;
    #[test]
    fn local() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let p = tcp(&Host { host: "127.0.0.1".into(), port }, None, Duration::from_secs(1));
        assert!(p.ms >= 1, "{p:?}");
        drop(l);
        let p = tcp(&Host { host: "127.0.0.1".into(), port }, None, Duration::from_secs(1));
        assert_eq!(p.ms, -1);
    }
}
