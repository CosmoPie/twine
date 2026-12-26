use twine_core::runtime::ProcessEnumerator;
use twine_win::WinProcessEnumerator;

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
