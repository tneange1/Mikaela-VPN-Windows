fn main() {
    // Windows: TUN (wintun) и брандмауэр требуют прав администратора — манифест requireAdministrator
    let attrs = tauri_build::Attributes::new()
        .windows_attributes(tauri_build::WindowsAttributes::new().app_manifest(include_str!("windows/app.manifest")));
    tauri_build::try_build(attrs).expect("tauri-build");
}
