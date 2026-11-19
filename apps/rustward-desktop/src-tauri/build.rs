fn main() {
    // Only `ipc_call` and `relaunch_elevated` are exposed; their generated
    // permissions are the only ones granted (capabilities/default.json).
    let attributes = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(&["ipc_call", "relaunch_elevated"]));
    if let Err(e) = tauri_build::try_build(attributes) {
        eprintln!("tauri-build failed: {e:#}");
        std::process::exit(1);
    }
}
