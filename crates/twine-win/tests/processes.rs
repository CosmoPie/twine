use std::path::PathBuf;

use twine_core::runtime::ProcessEnumerator;
use twine_win::{
    WinProcessEnumerator, discover_installed_exe_paths, extract_exe_icon_rgba,
    parse_display_icon_exe, parse_muicache_exe_key,
};

#[test]
fn enumerates_live_windows_exe_processes() {
    let list = WinProcessEnumerator
        .list_running()
        .expect("enumerate running processes");

    assert!(!list.is_empty(), "expected at least one running .exe");
    assert!(
        list.iter()
            .all(|p| p.name.to_ascii_lowercase().ends_with(".exe")),
        "every enumerated desktop entry must end with .exe"
    );

    // Our own test runner executable must appear in the live snapshot with a resolved full path.
    let current_exe_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .expect("current test exe filename");

    let self_entry = list
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(&current_exe_name))
        .expect("current test runner .exe found in running processes");
    assert!(
        self_entry.path.is_some(),
        "expected full path resolved for current process"
    );
}

#[test]
fn parses_display_icon_and_muicache_exe_paths() {
    assert_eq!(
        parse_display_icon_exe(r#""C:\App\Gemini.exe",0"#),
        Some(PathBuf::from(r"C:\App\Gemini.exe"))
    );
    assert_eq!(
        parse_display_icon_exe(r"C:\Program Files\Comfy Desktop\Comfy Desktop.exe,0"),
        Some(PathBuf::from(
            r"C:\Program Files\Comfy Desktop\Comfy Desktop.exe"
        ))
    );
    assert_eq!(parse_display_icon_exe(r"C:\App\app.ico"), None);

    assert_eq!(
        parse_muicache_exe_key(r"C:\Apps\Telegram.exe.FriendlyAppName"),
        Some(PathBuf::from(r"C:\Apps\Telegram.exe"))
    );
    assert_eq!(
        parse_muicache_exe_key(r"C:\Apps\Telegram.exe.ApplicationCompany"),
        None
    );
    assert_eq!(
        parse_muicache_exe_key(r"C:\Apps\readme.txt.FriendlyAppName"),
        None
    );
}

#[test]
fn discovers_installed_exe_paths_and_extracts_icons_off_main_thread() {
    let map = discover_installed_exe_paths();
    for (name, path) in &map {
        assert_eq!(name, &name.to_ascii_lowercase());
        assert!(
            std::path::Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe")),
            "unexpected key: {name}"
        );
        assert!(path.is_file(), "missing path returned: {}", path.display());
    }

    let explorer = PathBuf::from(r"C:\Windows\explorer.exe");
    if explorer.is_file() {
        let (w, h, rgba) = std::thread::spawn(move || extract_exe_icon_rgba(&explorer))
            .join()
            .expect("icon thread did not panic")
            .expect("explorer.exe icon extracted");
        assert!(w >= 16 && h >= 16, "unexpected icon dims: {w}x{h}");
        assert_eq!(rgba.len(), (w as usize) * (h as usize) * 4);
    }
}
