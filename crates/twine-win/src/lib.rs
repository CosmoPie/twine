//! Windows 11 platform integration layer for Twine.
//!
//! Provides Job Object child process isolation, RAM-only core log streaming,
//! crash-safe `WinINet` system proxy management, and Windows 11 theme detection.

pub mod autostart;
pub mod cleanup;
pub mod clipboard;
pub mod error;
pub mod hotkey;
pub mod icons;
pub mod ipc_client;
pub mod job;
pub mod net_watch;
pub mod paths;
pub mod probe;
pub mod process;
pub mod processes;
pub mod qr;
pub mod service_ctl;
pub mod single_instance;
pub mod sysproxy;
pub mod theme;
pub mod tray_icon;
pub mod window_nav;

pub use autostart::{is_autostart_enabled, set_autostart};
pub use cleanup::{
    CleanupReport, TraceReport, clean_network_traces, install_console_ctrl_cleanup,
    run_emergency_cleanup, run_proxy_guard, scan_network_traces, spawn_proxy_guard,
};
pub use clipboard::{copy_text_to_clipboard, read_text_from_clipboard};
pub use error::WinError;
pub use hotkey::{GlobalHotkeyGuard, TOGGLE_CONNECT_HOTKEY_ID};
pub use icons::extract_exe_icon_rgba;
pub use ipc_client::{ServiceIpcClient, ServicePingInfo};
pub use net_watch::NetworkChangeWatcher;
pub use paths::{app_data_dir, documents_dir, find_cores_dir};
pub use probe::{
    probe_icmp_batch, probe_icmp_batch_with_cancel, probe_icmp_batch_with_progress,
    probe_speed_batched, probe_speed_batched_with_progress,
    probe_speed_provider_batched_with_cancel, probe_url_delay_batched, probe_url_delay_batched_ex,
    probe_url_delay_batched_with_cancel, probe_url_delay_batched_with_progress,
};
pub use process::{
    CoreKind, WinCoreRunner, compile_ruleset_srs, reserve_free_port, validate_core_config,
};
pub use processes::{
    WinProcessEnumerator, discover_installed_exe_paths, parse_display_icon_exe,
    parse_muicache_exe_key,
};
pub use qr::{decode_qr_from_file, decode_qr_from_screen, pick_qr_image_file};
pub use service_ctl::{
    ElevatedRunOutcome, find_service_exe, install_service_elevated,
    install_service_elevated_with_cancel, uninstall_service_elevated,
};
pub use single_instance::{
    SingleInstanceGuard, are_uri_schemes_registered, extract_deep_link_payload,
    forward_to_running_instance, is_deep_link_arg, set_uri_schemes_registered,
};
pub use sysproxy::WinSystemProxy;
pub use theme::{
    CreateCloakGuard, HighResTimerGuard, are_windows_animations_enabled, bring_window_to_front,
    canvas_color_bgr, dwm_flush, is_windows_dark_theme, paint_window_background,
    paint_window_background_ex, primary_monitor_refresh_hz, set_window_cloaked,
    set_window_dark_titlebar, set_window_material,
};
pub use tray_icon::{
    FlyoutDismissHook, TrayClickEvent, WinTrayIcon, configure_tray_flyout_hwnd,
    configure_tray_flyout_hwnd_ex, position_and_show_flyout,
};
pub use twine_core::{SING_BOX_VERSION, XRAY_CORE_VERSION};
pub use twine_ipc::IPC_PROTOCOL_VERSION;
pub use window_nav::{MouseNavButton, XButtonHook};
