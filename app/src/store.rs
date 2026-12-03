//! Хранилище: папка данных, настройки, правила, зашифрованные сессия и кэш подписки, HWID.
//! Windows: %APPDATA%\Mikaela VPN (та же папка, что у прежней версии — правила, настройки и HWID сохраняются).
//! Linux: ~/.config/mikaela-vpn.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::OnceLock;

pub fn dir() -> PathBuf {
    static D: OnceLock<PathBuf> = OnceLock::new();
    D.get_or_init(|| {
        let base = dirs::config_dir().unwrap_or_else(std::env::temp_dir);
        let d = if cfg!(windows) { base.join("Mikaela VPN") } else { base.join("mikaela-vpn") };
        let _ = std::fs::create_dir_all(&d);
        d
    }).clone()
}
pub fn file(name: &str) -> PathBuf { dir().join(name) }

pub fn read_json(name: &str) -> Value {
    std::fs::read_to_string(file(name)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null)
}
pub fn write_json(name: &str, v: &Value) {
    let _ = std::fs::write(file(name), serde_json::to_vec_pretty(v).unwrap_or_default());
}

// ---------- настройки ----------
pub fn settings() -> serde_json::Map<String, Value> {
    match read_json("settings.json") { Value::Object(m) => m, _ => Default::default() }
}
pub fn set_setting(k: &str, v: Value) {
    let mut s = settings();
    s.insert(k.into(), v);
    write_json("settings.json", &Value::Object(s));
}

// ---------- шифрование (Windows: DPAPI текущего пользователя; Linux: файл доступен только владельцу) ----------
#[cfg(windows)]
fn protect(data: &[u8], enc: bool) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB};
    unsafe {
        let inp = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        let ok = if enc {
            CryptProtectData(&inp, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), 0, &mut out)
        } else {
            CryptUnprotectData(&inp, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), 0, &mut out)
        };
        if ok == 0 { return None; }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData as _);
        Some(v)
    }
}
#[cfg(not(windows))]
fn protect(data: &[u8], _enc: bool) -> Option<Vec<u8>> { Some(data.to_vec()) }

pub fn save_secret(name: &str, v: Option<&Value>) {
    let p = file(name);
    let Some(v) = v else { let _ = std::fs::remove_file(&p); return; };
    let Some(b) = protect(&serde_json::to_vec(v).unwrap_or_default(), true) else { return; };
    let _ = std::fs::write(&p, b);
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)); }
}
pub fn load_secret(name: &str) -> Option<Value> {
    let b = std::fs::read(file(name)).ok()?;
    serde_json::from_slice(&protect(&b, false)?).ok()
}

// ---------- HWID (тот же алгоритм, что в прежней версии: устройство не занимает новый слот) ----------
pub fn hwid() -> String {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| {
        let f = file("hwid.txt");
        if let Ok(s) = std::fs::read_to_string(&f) { let s = s.trim().to_string(); if !s.is_empty() { return s; } }
        let g = crate::sys::machine_id().unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let h = hex::encode(Sha256::digest(format!("{g}mikaela-vpn").as_bytes()))[..32].to_string();
        let _ = std::fs::write(&f, &h);
        h
    }).clone()
}
