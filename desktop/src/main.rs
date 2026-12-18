// Signet desktop: a native window around the same web app in ../web.
// No Tauri commands or plugins are exposed to the page; it gets no more
// access to the system than it has in a browser tab.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("failed to start Signet");
}
