# Mikaela VPN — Windows и Linux

Десктоп-клиент Mikaela VPN. Ядро и вся логика — **Rust**, интерфейс — веб-страница в системном WebView (Tauri).

- `core/` — общее ядро (то же, что в Android-клиенте): подписка панели (Xray JSON), конфиги Xray и sing-box, маршрутизация по приложениям и доменам, пинг.
- `app/` — приложение: кабинет (вход, подписка, устройства, оплата), процессы Xray + sing-box, системный прокси, Kill Switch (Windows), автозапуск, трей, Discord, обновления по каналам.
- `ui/` — интерфейс (`bridge.js` связывает его с ядром).

Туннель: Xray (VLESS/Reality и др., SOCKS на 127.0.0.1) + sing-box (TUN или системный прокси).

## Сборки
GitHub Actions (`.github/workflows/build.yml`) на ветках `stable`, `ptb`, `dev`:
- Windows: `Mikaela-VPN.exe` (установщик; прежняя версия удаляется сама, настройки и правила сохраняются);
- Linux: `Mikaela-VPN.AppImage` (любой дистрибутив), `Mikaela-VPN.deb` (Ubuntu/Debian), `Mikaela-VPN.rpm` (Fedora), `Mikaela-VPN.pkg.tar.zst` (Arch: `sudo pacman -U`).

stable — релиз `vX.Y.Z` (версия из `app/Cargo.toml`), ptb/dev — пререлизы `vX.Y.Z-ptb.N` / `vX.Y.Z-dev.N`.

Linux: для режима TUN sing-box нужны права на сеть — при первом подключении приложение один раз спросит пароль (pkexec). Без пароля работает режим «Системный прокси».

## Локально
```
cargo test -p mikaela-core
npm i -g @tauri-apps/cli@2 && cd app && tauri dev
```
Для запуска туннеля положите в `bin/` xray, sing-box, geoip.dat, geosite.dat (и wintun.dll на Windows).
