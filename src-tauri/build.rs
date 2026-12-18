fn main() {
    // WinDivert загружает драйвер ядра, поэтому приложение всегда запускается
    // от имени администратора (манифест requireAdministrator).
    let attrs = tauri_build::Attributes::new()
        .windows_attributes(tauri_build::WindowsAttributes::new().app_manifest(include_str!("app.manifest")));
    tauri_build::try_build(attrs).expect("tauri-build");
}
