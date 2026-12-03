//! Mikaela VPN — общее ядро для Windows, Linux и Android.
//! Подписка (Xray JSON из панели), конфиги Xray и sing-box, маршрутизация по приложениям и доменам, пинг.
//! Ядро не делает сетевых запросов к кабинету и не хранит данные: это чистые функции, их вызывают
//! десктоп-клиент (Tauri) и Android (JNI).
pub mod ping;
pub mod route;
pub mod session;
pub mod sub;
pub mod util;

pub use route::{Platform, Rule};
pub use session::{Opts, Session};
pub use sub::{Entry, Host};
