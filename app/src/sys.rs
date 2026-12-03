//! Всё, что зависит от ОС: системный прокси, Kill Switch, автозапуск, списки процессов, права на TUN.
use crate::log::log;
use crate::store;
use mikaela_core::Platform;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(windows)]
pub const OS_NAME: &str = "Windows";
#[cfg(not(windows))]
pub const OS_NAME: &str = "Linux";
#[cfg(windows)]
pub const PLATFORM: Platform = Platform::Windows;
#[cfg(not(windows))]
pub const PLATFORM: Platform = Platform::Linux;

/// Команда без окна консоли.
pub fn cmd(prog: &str) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(prog);
    #[cfg(windows)]
    { use std::os::windows::process::CommandExt; c.creation_flags(0x0800_0000); }
    c
}
fn out(c: &mut Command) -> Option<String> {
    let o = c.output().ok()?;
    if !o.status.success() { return None; }
    Some(String::from_utf8_lossy(&o.stdout).to_string())
}
fn ps(script: &str) -> Result<String, String> {
    let o = cmd("powershell").args(["-NoProfile", "-NonInteractive", "-Command", script]).output().map_err(|e| e.to_string())?;
    if o.status.success() { Ok(String::from_utf8_lossy(&o.stdout).to_string()) } else { Err(String::from_utf8_lossy(&o.stderr).chars().take(200).collect()) }
}

pub fn open_url(app: &tauri::AppHandle, url: &str) {
    use tauri_plugin_opener::OpenerExt;
    let _ = app.opener().open_url(url, None::<&str>);
}

pub fn os_version() -> String {
    if cfg!(windows) {
        out(cmd("cmd").args(["/c", "ver"])).and_then(|s| s.split("Version ").nth(1).map(|v| v.trim().trim_end_matches(']').to_string())).unwrap_or_default()
    } else {
        std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_default()
    }
}
pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
        .unwrap_or_else(|| "PC".into())
}
pub fn machine_id() -> Option<String> {
    if cfg!(windows) {
        let s = out(cmd("reg").args(["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"]))?;
        s.split_whitespace().skip_while(|w| *w != "REG_SZ").nth(1).map(String::from)
    } else {
        std::fs::read_to_string("/etc/machine-id").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    }
}

// ---------- системный прокси ----------
static PROXY_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(windows)]
const REG: &str = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
#[cfg(windows)]
const INET_REFRESH: &str = "$s='[DllImport(\"wininet.dll\")]public static extern bool InternetSetOption(IntPtr h,int o,IntPtr b,int l);';$t=Add-Type -MemberDefinition $s -Name W -Namespace N -PassThru;$t::InternetSetOption([IntPtr]::Zero,39,[IntPtr]::Zero,0)|Out-Null;$t::InternetSetOption([IntPtr]::Zero,37,[IntPtr]::Zero,0)|Out-Null";

pub fn proxy_off_sync() {
    #[cfg(windows)]
    { let _ = cmd("reg").args(["add", REG, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"]).output(); }
    #[cfg(not(windows))]
    { if store::settings().get("gnomeProxy").and_then(Value::as_bool).unwrap_or(false) { gnome_proxy(None); } }
}
pub fn proxy_on(port: u16) {
    #[cfg(windows)]
    {
        let add = |n: &str, t: &str, v: &str| { let _ = cmd("reg").args(["add", REG, "/v", n, "/t", t, "/d", v, "/f"]).output(); };
        add("ProxyServer", "REG_SZ", &format!("127.0.0.1:{port}"));
        add("ProxyOverride", "REG_SZ", "<local>;localhost;127.*;10.*;192.168.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*");
        add("ProxyEnable", "REG_DWORD", "1");
        let _ = cmd("powershell").args(["-NoProfile", "-NonInteractive", "-Command", INET_REFRESH]).spawn();
    }
    #[cfg(not(windows))]
    { gnome_proxy(Some(port)); store::set_setting("gnomeProxy", json!(true)); }
    PROXY_ACTIVE.store(true, Ordering::SeqCst);
    log("app", format!("системный прокси включён: 127.0.0.1:{port}"));
}
pub fn proxy_off() {
    if !PROXY_ACTIVE.swap(false, Ordering::SeqCst) { return; }
    proxy_off_sync();
    #[cfg(windows)]
    { let _ = cmd("powershell").args(["-NoProfile", "-NonInteractive", "-Command", INET_REFRESH]).spawn(); }
    #[cfg(not(windows))]
    store::set_setting("gnomeProxy", json!(false));
    log("app", "системный прокси выключен");
}
/// GNOME / Cinnamon / Budgie / MATE (gsettings). KDE и другие окружения читают переменные прокси сами.
#[cfg(not(windows))]
fn gnome_proxy(port: Option<u16>) {
    let g = |a: &[&str]| { let _ = Command::new("gsettings").args(a).output(); };
    match port {
        Some(p) => {
            let p = p.to_string();
            for k in ["http", "https", "socks"] {
                let sch = format!("org.gnome.system.proxy.{k}");
                g(&["set", &sch, "host", "127.0.0.1"]);
                g(&["set", &sch, "port", &p]);
            }
            g(&["set", "org.gnome.system.proxy", "ignore-hosts", "['localhost', '127.0.0.0/8', '10.0.0.0/8', '192.168.0.0/16', '172.16.0.0/12', '::1']"]);
            g(&["set", "org.gnome.system.proxy", "mode", "manual"]);
        }
        None => g(&["set", "org.gnome.system.proxy", "mode", "none"]),
    }
}

// ---------- Kill Switch (Windows: брандмауэр; Linux пока не поддерживается) ----------
static KS_ACTIVE: AtomicBool = AtomicBool::new(false);
pub const KS_SUPPORTED: bool = cfg!(windows);
pub fn ks_active() -> bool { KS_ACTIVE.load(Ordering::SeqCst) }
pub fn ks_on() {
    if ks_active() || !store::settings().get("ks").and_then(Value::as_bool).unwrap_or(false) || !KS_SUPPORTED { return; }
    let me = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    let bins = crate::engine::bin_dir();
    let apps = [me, bins.join("xray.exe").to_string_lossy().into(), bins.join("sing-box.exe").to_string_lossy().into()];
    let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let g = "'MikaelaVPN-KS'";
    let mut s = format!("$ErrorActionPreference='Stop';Get-NetFirewallRule -Group {g} -ErrorAction SilentlyContinue | Remove-NetFirewallRule;");
    for (i, p) in apps.iter().enumerate() { s += &format!("New-NetFirewallRule -DisplayName 'Mikaela KS app {i}' -Group {g} -Direction Outbound -Action Allow -Program {} -Profile Any | Out-Null;", q(p)); }
    s += &format!("New-NetFirewallRule -DisplayName 'Mikaela KS dns udp' -Group {g} -Direction Outbound -Action Allow -Service Dnscache -Protocol UDP -RemotePort 53 -Profile Any | Out-Null;");
    s += &format!("New-NetFirewallRule -DisplayName 'Mikaela KS dns tcp' -Group {g} -Direction Outbound -Action Allow -Service Dnscache -Protocol TCP -RemotePort 53 -Profile Any | Out-Null;");
    s += &format!("New-NetFirewallRule -DisplayName 'Mikaela KS dhcp' -Group {g} -Direction Outbound -Action Allow -Service Dhcp -Protocol UDP -RemotePort 67 -Profile Any | Out-Null;");
    s += "Set-NetFirewallProfile -All -DefaultOutboundAction Block";
    match ps(&s) {
        Ok(_) => { KS_ACTIVE.store(true, Ordering::SeqCst); let _ = std::fs::write(store::file("ks-active"), "1"); log("app", "Kill Switch: интернет заблокирован до повторного подключения"); }
        Err(e) => log("app", format!("Kill Switch не включился: {e}")),
    }
}
pub fn ks_off(force: bool) {
    if !KS_SUPPORTED || (!ks_active() && !force) { return; }
    if let Err(e) = ps("Set-NetFirewallProfile -All -DefaultOutboundAction Allow;Get-NetFirewallRule -Group 'MikaelaVPN-KS' -ErrorAction SilentlyContinue | Remove-NetFirewallRule") {
        log("app", format!("Kill Switch: не удалось снять блокировку: {e}"));
        return;
    }
    KS_ACTIVE.store(false, Ordering::SeqCst);
    let _ = std::fs::remove_file(store::file("ks-active"));
    log("app", "Kill Switch: блокировка снята");
}

// ---------- процессы ----------
pub fn other_vpn_adapter() -> Option<String> {
    #[cfg(windows)]
    {
        let s = out(cmd("netsh").args(["interface", "show", "interface"]))?;
        s.lines().find(|l| { let l = l.to_lowercase(); ["happ", "nekoray", "clash", "v2ray"].iter().any(|k| l.contains(k)) })
            .map(|l| l.split("  ").filter(|x| !x.trim().is_empty()).last().unwrap_or("").trim().to_string())
    }
    #[cfg(not(windows))]
    {
        let rd = std::fs::read_dir("/sys/class/net").ok()?;
        rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().to_string())
            .find(|n| { let l = n.to_lowercase(); ["happ", "nekoray", "clash", "v2ray", "hiddify"].iter().any(|k| l.contains(k)) })
    }
}

/// Остановить процесс прошлого запуска, если это наш Xray / sing-box.
pub fn kill_if_core(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let o = out(cmd("tasklist").args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])).unwrap_or_default().to_lowercase();
        if o.contains("xray.exe") || o.contains("sing-box.exe") { return cmd("taskkill").args(["/PID", &pid.to_string(), "/F"]).output().map(|o| o.status.success()).unwrap_or(false); }
        false
    }
    #[cfg(not(windows))]
    {
        let c = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        if matches!(c.trim(), "xray" | "sing-box") { unsafe { libc::kill(pid as i32, libc::SIGTERM) == 0 } } else { false }
    }
}

/// Папка, откуда запускать sing-box. Linux: для TUN нужен CAP_NET_ADMIN — копия sing-box в папке данных,
/// права выдаются один раз через окно пароля (pkexec setcap). После обновления приложения — снова один раз.
pub fn singbox_dir(tun: bool) -> Result<PathBuf, String> {
    let bins = crate::engine::bin_dir();
    #[cfg(windows)]
    { let _ = tun; Ok(bins) }
    #[cfg(not(windows))]
    {
        if !tun || has_cap(&bins.join("sing-box")) { return Ok(bins); }
        let d = store::file("bin");
        let _ = std::fs::create_dir_all(&d);
        let src = bins.join("sing-box");
        let dst = d.join("sing-box");
        let same = std::fs::read(&src).ok().zip(std::fs::read(&dst).ok()).map(|(a, b)| a == b).unwrap_or(false);
        if !same {
            let _ = std::fs::remove_file(&dst);
            std::fs::copy(&src, &dst).map_err(|e| format!("не скопировал sing-box: {e}"))?;
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755));
        }
        if !has_cap(&dst) {
            log("app", "TUN: запрашиваю права на сетевой интерфейс (одно окно пароля)");
            let st = Command::new("pkexec").args(["setcap", "cap_net_admin,cap_net_raw,cap_net_bind_service+ep"]).arg(&dst).status()
                .map_err(|_| "нет pkexec: выполните «sudo setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep ~/.config/mikaela-vpn/bin/sing-box» или включите режим «Системный прокси»".to_string())?;
            if !st.success() || !has_cap(&dst) { return Err("Нет прав на TUN: пароль не введён. Повторите подключение или включите режим «Системный прокси».".into()); }
        }
        Ok(d)
    }
}
#[cfg(not(windows))]
fn has_cap(p: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return false };
    let name = c"security.capability";
    unsafe { libc::getxattr(c.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) > 0 }
}

/// Запущенные приложения с окнами (Windows) / программы пользователя (Linux).
pub fn procs() -> Value {
    #[cfg(windows)]
    {
        let s = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Process | Where-Object {$_.MainWindowTitle} | Select-Object @{n='name';e={$_.ProcessName+'.exe'}},@{n='path';e={$_.Path}},@{n='title';e={$_.MainWindowTitle}} | ConvertTo-Json -Compress";
        let a = ps_list(s);
        let mut seen = std::collections::HashSet::new();
        let mut v: Vec<Value> = a.into_iter().filter(|x| {
            let n = x["name"].as_str().unwrap_or("").to_lowercase();
            !n.is_empty() && !matches!(n.as_str(), "xray.exe" | "sing-box.exe" | "mikaela vpn.exe" | "mikaela-vpn.exe") && seen.insert(n)
        }).map(|x| json!({"name": x["name"], "path": x["path"].as_str().unwrap_or(""), "title": x["title"].as_str().unwrap_or("").chars().take(60).collect::<String>()})).collect();
        v.sort_by_key(|x| x["name"].as_str().unwrap_or("").to_lowercase());
        json!(v)
    }
    #[cfg(not(windows))]
    {
        let uid = unsafe { libc::getuid() };
        let mut seen = std::collections::HashSet::new();
        let mut v: Vec<Value> = Vec::new();
        for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let pid = e.file_name().to_string_lossy().to_string();
            if !pid.chars().all(|c| c.is_ascii_digit()) { continue; }
            use std::os::unix::fs::MetadataExt;
            if e.metadata().map(|m| m.uid()).unwrap_or(0) != uid { continue; }
            let Ok(path) = std::fs::read_link(format!("/proc/{pid}/exe")) else { continue };
            let p = path.to_string_lossy().to_string();
            if !(p.starts_with("/usr/") || p.starts_with("/opt/") || p.contains("/.local/") || p.starts_with("/snap/") || p.starts_with("/app/")) { continue; }
            let name = path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            if name.is_empty() || matches!(name.as_str(), "xray" | "sing-box" | "mikaela-vpn" | "Mikaela VPN") || is_linux_system(&name) { continue; }
            if seen.insert(name.clone()) { v.push(json!({"name": name, "path": p, "title": ""})); }
        }
        v.sort_by_key(|x| x["name"].as_str().unwrap_or("").to_lowercase());
        json!(v)
    }
}
#[cfg(not(windows))]
fn is_linux_system(n: &str) -> bool {
    n.starts_with("gnome-") || n.starts_with("gvfs") || n.starts_with("xdg-") || n.starts_with("at-spi") || n.starts_with("kde") || n.starts_with("plasma")
        || matches!(n, "bash" | "zsh" | "fish" | "sh" | "dbus-daemon" | "dbus-broker" | "pipewire" | "pipewire-pulse" | "wireplumber" | "pulseaudio" | "systemd" | "Xwayland" | "Xorg" | "ibus-daemon" | "sleep" | "cat")
}

/// Приложения с активными соединениями (для предложений при первичной настройке маршрутизации).
pub fn net_apps() -> Value {
    #[cfg(windows)]
    {
        let s = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $g=@{}; Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | ForEach-Object { $g[$_.OwningProcess]++ }; Get-Process | Where-Object { $g.ContainsKey($_.Id) -and $_.Path } | Select-Object @{n='name';e={$_.ProcessName+'.exe'}},@{n='path';e={$_.Path}},@{n='n';e={$g[$_.Id]}} | ConvertTo-Json -Compress";
        let mut by: Vec<Value> = Vec::new();
        for x in ps_list(s) {
            let n = x["name"].as_str().unwrap_or("").to_string();
            let p = x["path"].as_str().unwrap_or("").to_lowercase();
            let skip = ["xray", "sing-box", "mikaela vpn", "mikaela-vpn", "svchost", "system", "lsass", "services", "wininit", "csrss", "smss", "spoolsv", "searchhost", "searchapp", "backgroundtaskhost", "msedgewebview2", "runtimebroker"]
                .iter().any(|k| n.to_lowercase() == format!("{k}.exe"));
            if n.is_empty() || skip || p.contains("\\windows\\") { continue; }
            let c = x["n"].as_u64().unwrap_or(1);
            if let Some(e) = by.iter_mut().find(|e| e["name"].as_str().unwrap_or("").eq_ignore_ascii_case(&n)) { e["n"] = json!(e["n"].as_u64().unwrap_or(0) + c); }
            else { by.push(json!({"name": n, "path": x["path"], "n": c})); }
        }
        by.sort_by_key(|x| std::cmp::Reverse(x["n"].as_u64().unwrap_or(0)));
        by.truncate(12);
        json!(by)
    }
    #[cfg(not(windows))]
    {
        // ss -tnpH: users:(("firefox",pid=123,fd=45))
        let o = out(Command::new("ss").args(["-tnpH", "state", "established"])).unwrap_or_default();
        let mut by: Vec<Value> = Vec::new();
        for l in o.lines() {
            let Some(i) = l.find("((\"") else { continue };
            let n = l[i + 3..].split('"').next().unwrap_or("").to_string();
            if n.is_empty() || matches!(n.as_str(), "xray" | "sing-box" | "mikaela-vpn") || is_linux_system(&n) { continue; }
            if let Some(e) = by.iter_mut().find(|e| e["name"] == n) { e["n"] = json!(e["n"].as_u64().unwrap_or(0) + 1); }
            else { by.push(json!({"name": n, "path": "", "n": 1})); }
        }
        by.sort_by_key(|x| std::cmp::Reverse(x["n"].as_u64().unwrap_or(0)));
        by.truncate(12);
        json!(by)
    }
}
#[cfg(windows)]
fn ps_list(s: &str) -> Vec<Value> {
    match ps(s).ok().and_then(|t| serde_json::from_str::<Value>(t.trim()).ok()) {
        Some(Value::Array(a)) => a,
        Some(v @ Value::Object(_)) => vec![v],
        _ => vec![],
    }
}

// ---------- автозапуск ----------
#[cfg(windows)]
const TASK: &str = "MikaelaVPN";
pub fn auto_get() -> Value {
    #[cfg(windows)]
    {
        match out(cmd("schtasks").args(["/Query", "/TN", TASK, "/XML"])) {
            Some(x) => json!({"on": true, "min": x.contains("--hidden")}),
            None => json!({"on": false, "min": false}),
        }
    }
    #[cfg(not(windows))]
    {
        match std::fs::read_to_string(autostart_file()) {
            Ok(x) => json!({"on": true, "min": x.contains("--hidden")}),
            Err(_) => json!({"on": false, "min": false}),
        }
    }
}
#[cfg(not(windows))]
fn autostart_file() -> PathBuf { dirs::config_dir().unwrap_or_default().join("autostart").join("mikaela-vpn.desktop") }

pub fn auto_set(on: bool, min: bool) -> Result<Value, String> {
    let exe = std::env::var("APPIMAGE").ok().unwrap_or_else(|| std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default());
    #[cfg(windows)]
    {
        if !on {
            let _ = cmd("schtasks").args(["/Delete", "/TN", TASK, "/F"]).output();
            log("app", "автозапуск выключен");
            return Ok(auto_get());
        }
        let esc = exe.replace('&', "&amp;").replace('<', "&lt;");
        let xml = format!(r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled><Delay>PT10S</Delay></LogonTrigger></Triggers>
  <Principals><Principal id="A"><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
  <Actions Context="A"><Exec><Command>{esc}</Command>{}</Exec></Actions>
</Task>"#, if min { "<Arguments>--hidden</Arguments>" } else { "" });
        let f = std::env::temp_dir().join("mikaela-task.xml");
        let mut b = vec![0xff, 0xfe];
        for u in xml.encode_utf16() { b.extend_from_slice(&u.to_le_bytes()); }
        std::fs::write(&f, b).map_err(|e| e.to_string())?;
        let o = cmd("schtasks").args(["/Create", "/TN", TASK, "/XML"]).arg(&f).arg("/F").output().map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(&f);
        if !o.status.success() { return Err(format!("Не удалось создать задачу: {}", String::from_utf8_lossy(&o.stderr).chars().take(160).collect::<String>())); }
    }
    #[cfg(not(windows))]
    {
        let f = autostart_file();
        if !on { let _ = std::fs::remove_file(&f); log("app", "автозапуск выключен"); return Ok(auto_get()); }
        let _ = std::fs::create_dir_all(f.parent().unwrap());
        let d = format!("[Desktop Entry]\nType=Application\nName=Mikaela VPN\nExec=\"{exe}\"{}\nIcon=mikaela-vpn\nX-GNOME-Autostart-enabled=true\n", if min { " --hidden" } else { "" });
        std::fs::write(&f, d).map_err(|e| e.to_string())?;
    }
    log("app", format!("автозапуск включён{}", if min { " (свёрнутым)" } else { "" }));
    Ok(auto_get())
}

pub fn log_adapters() {
    #[cfg(windows)]
    if let Some(s) = out(cmd("netsh").args(["interface", "ipv4", "show", "interfaces"])) {
        for l in s.lines().map(str::trim).filter(|l| !l.is_empty()).take(18) { log("tun", format!("iface: {l}")); }
    }
}
