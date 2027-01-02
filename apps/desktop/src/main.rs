//! Native Windows 11 desktop entry point for Twine (Slint 1.19 + native `SystemTrayIcon` + Tokio).

#![windows_subsystem = "windows"]

mod controller;
mod nav;
mod node_form;
mod presets;
mod qr_ui;
mod rule_editor;
mod textures;
mod tray;

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

thread_local! {
    static TRAY_DISMISS_HOOK: RefCell<Option<FlyoutDismissHook>> = const { RefCell::new(None) };
}

use anyhow::Result;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::ComponentHandle;
use tokio::sync::mpsc;
use twine_core::runtime::SystemProxyAdapter;
use twine_core::storage::{ConfigStore, JsonFileStore};
use twine_win::{
    CreateCloakGuard, FlyoutDismissHook, GlobalHotkeyGuard, HighResTimerGuard, MouseNavButton,
    NetworkChangeWatcher, SING_BOX_VERSION, SingleInstanceGuard, TOGGLE_CONNECT_HOTKEY_ID,
    TrayClickEvent, WinSystemProxy, WinTrayIcon, XButtonHook, XRAY_CORE_VERSION, app_data_dir,
    are_windows_animations_enabled, bring_window_to_front, canvas_color_bgr,
    configure_tray_flyout_hwnd_ex, dwm_flush, forward_to_running_instance,
    install_console_ctrl_cleanup, is_deep_link_arg, is_windows_dark_theme,
    paint_window_background_ex, position_and_show_flyout, primary_monitor_refresh_hz,
    run_emergency_cleanup, run_proxy_guard, set_window_cloaked, set_window_material,
};

use controller::{
    ConnectCancelState, Controller, RoutingProfileForm, SharedCancelHandle, SharedConnectCancel,
    UiCommand,
};
use nav::{NavHistory, NavLocation};
use textures::{DialState, render_dial_ticks, render_halftone_bg_ex};
use tray::{TrayIconState, render_tray_icon_rgba};

slint::include_modules!();

#[allow(clippy::too_many_lines)]
fn main() -> Result<()> {
    // Internal watchdog mode: `twine.exe --proxy-guard <parent_pid> <backup_path>`.
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 4 && args[1] == "--proxy-guard" {
        if let Ok(parent_pid) = args[2].parse::<u32>() {
            run_proxy_guard(parent_pid, &PathBuf::from(&args[3]));
        }
        return Ok(());
    }
    // Installer / uninstaller helper: ask a running Twine instance to shut down cleanly.
    if args.iter().skip(1).any(|a| a == "--quit") {
        let _ = forward_to_running_instance("QUIT");
        return Ok(());
    }
    // Uninstaller helper: restore/reset Windows System Proxy strictly if owned by Twine.
    if args.iter().skip(1).any(|a| a == "--uninstall-reset-proxy") {
        let proxy = WinSystemProxy::new(app_data_dir());
        let _ = proxy.reset_if_twine_owned();
        return Ok(());
    }

    let start_minimized_arg = args.iter().any(|a| a == "--minimized");
    let deep_link_arg = args
        .windows(2)
        .find(|w| w[0] == "--deep-link")
        .map(|w| w[1].clone())
        .filter(|a| is_deep_link_arg(a))
        .or_else(|| args.iter().skip(1).find(|a| is_deep_link_arg(a)).cloned());

    // Single-instance guard: forward deep links or activate the already-running window.
    let Some(single_instance) = SingleInstanceGuard::acquire() else {
        let payload = deep_link_arg.as_deref().unwrap_or("ACTIVATE");
        let _ = forward_to_running_instance(payload);
        return Ok(());
    };

    // Safety nets: restore system proxy and stop service TUN on panic, Ctrl+C, logoff, or shutdown.
    let data_dir = app_data_dir();
    let panic_data_dir = data_dir.clone();
    install_console_ctrl_cleanup(data_dir.clone());
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let proxy = WinSystemProxy::new(&panic_data_dir);
        let _ = proxy.recover_if_dirty();
        default_hook(info);
    }));

    let initial_settings = JsonFileStore::new(&data_dir)
        .load_settings()
        .unwrap_or_default();
    let window = AppWindow::new()?;
    let accent_rgb = apply_initial_window_visuals(&window, &initial_settings);
    let hero_size = Rc::new(Cell::new((600.0_f32, 640.0_f32)));
    let start_hidden = start_minimized_arg && initial_settings.start_minimized;
    let high_res_slot: Arc<Mutex<Option<HighResTimerGuard>>> = Arc::new(Mutex::new(
        (!start_hidden && initial_settings.high_refresh_rate).then(HighResTimerGuard::acquire),
    ));

    // Custom Windows 11 Slint TrayApp flyout + native Shell_NotifyIconW host.
    let tray = TrayApp::new()?;
    {
        let main_theme = window.global::<Theme>();
        let tray_theme = tray.global::<Theme>();
        tray_theme.set_theme_mode(main_theme.get_theme_mode());
        tray_theme.set_window_material(main_theme.get_window_material());
        tray_theme.set_dark_mode(main_theme.get_dark_mode());
        tray_theme.set_accent_idx(main_theme.get_accent_idx());
        tray_theme.set_reduce_motion(main_theme.get_reduce_motion());
    }
    let _ = accent_rgb;

    let (tx, rx) = mpsc::unbounded_channel::<UiCommand>();
    let cancel_handle: SharedCancelHandle = Arc::new(std::sync::Mutex::new(None));
    let cancel_for_bg = Arc::clone(&cancel_handle);
    let connect_cancel: SharedConnectCancel = Arc::new(ConnectCancelState::default());
    let connect_cancel_for_bg = Arc::clone(&connect_cancel);
    let ui_weak = window.as_weak();
    let tray_weak = tray.as_weak();

    let tray_visible = Arc::new(AtomicBool::new(false));
    let tray_reveal_gen = Arc::new(AtomicU64::new(0));
    let tray_last_dismiss: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let main_initial_shown = Arc::new(AtomicBool::new(false));

    // Spawn native Win32 tray icon: left-click opens main window, right-click opens Twine flyout.
    let win_tray = {
        let win_ev = window.as_weak();
        let tray_ev = tray.as_weak();
        let tx_ev = tx.clone();
        let visible_ev = Arc::clone(&tray_visible);
        let gen_ev = Arc::clone(&tray_reveal_gen);
        let last_dismiss_ev = Arc::clone(&tray_last_dismiss);
        let high_res_ev = Arc::clone(&high_res_slot);
        let initial_shown_ev = Arc::clone(&main_initial_shown);
        Arc::new(WinTrayIcon::spawn(
            render_tray_icon_rgba(TrayIconState::Disconnected),
            "Twine — Disconnected".to_owned(),
            move |event| match event {
                TrayClickEvent::LeftClick => {
                    let win_w = win_ev.clone();
                    let tray_w = tray_ev.clone();
                    let tx_l = tx_ev.clone();
                    let vis_l = Arc::clone(&visible_ev);
                    let gen_l = Arc::clone(&gen_ev);
                    let hr_l = Arc::clone(&high_res_ev);
                    let shown_l = Arc::clone(&initial_shown_ev);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(t) = tray_w.upgrade() {
                            hide_tray_flyout(&t, &vis_l, &gen_l);
                        } else {
                            vis_l.store(false, Ordering::Relaxed);
                        }
                        if let Some(win) = win_w.upgrade() {
                            show_main_window(&win, &shown_l);
                            if win.global::<AppData>().get_settings_high_refresh_rate()
                                && let Ok(mut guard) = hr_l.lock()
                                && guard.is_none()
                            {
                                *guard = Some(HighResTimerGuard::acquire());
                            }
                            let _ = tx_l.send(UiCommand::WindowVisibility(true));
                        }
                    });
                }
                TrayClickEvent::RightClick { x, y } => {
                    let tray_w = tray_ev.clone();
                    let vis_r = Arc::clone(&visible_ev);
                    let gen_r = Arc::clone(&gen_ev);
                    let last_r = Arc::clone(&last_dismiss_ev);
                    let _ = slint::invoke_from_event_loop(move || {
                        // Ignore right-click bounce immediately after blur-dismiss on the icon.
                        if last_r
                            .lock()
                            .ok()
                            .and_then(|g| *g)
                            .is_some_and(|t| t.elapsed() < Duration::from_millis(250))
                        {
                            return;
                        }
                        let Some(t) = tray_w.upgrade() else {
                            return;
                        };
                        if vis_r.load(Ordering::Relaxed) {
                            hide_tray_flyout(&t, &vis_r, &gen_r);
                            return;
                        }
                        t.set_profile_open(false);
                        t.set_flyout_revealed(false);
                        let dark = t.global::<Theme>().get_dark_mode();
                        let oled = t.global::<Theme>().get_oled_mode();
                        let _cloak = CreateCloakGuard::install(0, dark, oled);
                        let _ = t.show();
                        vis_r.store(true, Ordering::Relaxed);
                        if let Some(hwnd) = extract_win32_hwnd(&t) {
                            configure_tray_flyout_hwnd_ex(hwnd, dark, oled);
                            paint_window_background_ex(hwnd, dark, oled, false);
                            TRAY_DISMISS_HOOK.with(|cell| {
                                let needs_hook =
                                    cell.borrow().as_ref().is_none_or(|h| h.raw_hwnd() != hwnd);
                                if needs_hook {
                                    let tray_hide = tray_w.clone();
                                    let vis_hide = Arc::clone(&vis_r);
                                    let gen_hide = Arc::clone(&gen_r);
                                    let last_hide = Arc::clone(&last_r);
                                    // SAFETY: `hwnd` is the live Slint `TrayApp` window on this UI thread.
                                    *cell.borrow_mut() = unsafe {
                                        FlyoutDismissHook::install(hwnd, move || {
                                            if let Ok(mut g) = last_hide.lock() {
                                                *g = Some(Instant::now());
                                            }
                                            if let Some(tw) = tray_hide.upgrade() {
                                                hide_tray_flyout(&tw, &vis_hide, &gen_hide);
                                            } else {
                                                gen_hide.fetch_add(1, Ordering::Relaxed);
                                                vis_hide.store(false, Ordering::Relaxed);
                                            }
                                        })
                                    };
                                }
                            });
                            let scale = t.window().scale_factor().max(1.0);
                            #[allow(clippy::cast_possible_truncation)]
                            let phys_w = (332.0 * scale).round() as i32;
                            #[allow(clippy::cast_possible_truncation)]
                            let phys_h = (492.0 * scale).round() as i32;
                            let anchored_top = position_and_show_flyout(hwnd, x, y, phys_w, phys_h);
                            set_window_cloaked(hwnd, false);
                            t.set_reveal_from_top(anchored_top);
                        }
                        trigger_tray_reveal(&t, &gen_r);
                    });
                }
            },
        ))
    };
    let win_tray_for_bg = Arc::clone(&win_tray);
    let tx_for_bg = tx.clone();

    let bg_handle = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .expect("create Tokio runtime");
        rt.block_on(async move {
            let controller = Controller::initialize(
                ui_weak,
                tray_weak,
                win_tray_for_bg,
                tx_for_bg,
                cancel_for_bg,
                connect_cancel_for_bg,
            );
            controller.run(rx).await;
        });
    });

    let halftone_timer = Rc::new(slint::Timer::default());
    let hook_slot: Rc<RefCell<Option<XButtonHook>>> = Rc::new(RefCell::new(None));
    wire_ui_callbacks(
        &window,
        &tray,
        &tx,
        &hero_size,
        &halftone_timer,
        &high_res_slot,
        &cancel_handle,
        &connect_cancel,
        &hook_slot,
    );
    wire_tray_callbacks(
        &tray,
        &window,
        &tx,
        &high_res_slot,
        &tray_visible,
        &tray_reveal_gen,
        &connect_cancel,
        &main_initial_shown,
    );

    let history = Rc::new(RefCell::new(NavHistory::default()));
    wire_navigation_callbacks(&window, &history);
    wire_close_handler(
        &window,
        &tray,
        &tx,
        &high_res_slot,
        &tray_visible,
        &tray_reveal_gen,
    );

    // Forward secondary-instance activations, graceful quit requests & deep links into the UI / Tokio actor.
    {
        let tx_si = tx.clone();
        let win_si = window.as_weak();
        let tray_si = tray.as_weak();
        let vis_si = Arc::clone(&tray_visible);
        let gen_si = Arc::clone(&tray_reveal_gen);
        let hr_si = Arc::clone(&high_res_slot);
        let shown_si = Arc::clone(&main_initial_shown);
        single_instance.spawn_listener(move |msg| {
            let tx_ev = tx_si.clone();
            let hr_ev = Arc::clone(&hr_si);
            let shown_ev = Arc::clone(&shown_si);
            if msg == "QUIT" {
                let tray_q = tray_si.clone();
                let vis_q = Arc::clone(&vis_si);
                let gen_q = Arc::clone(&gen_si);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(t) = tray_q.upgrade() {
                        hide_tray_flyout(&t, &vis_q, &gen_q);
                    } else {
                        vis_q.store(false, Ordering::Relaxed);
                    }
                    let _ = slint::quit_event_loop();
                });
            } else if msg == "ACTIVATE" {
                let _ = win_si.upgrade_in_event_loop(move |win| {
                    show_main_window(&win, &shown_ev);
                    if win.global::<AppData>().get_settings_high_refresh_rate()
                        && let Ok(mut guard) = hr_ev.lock()
                        && guard.is_none()
                    {
                        *guard = Some(HighResTimerGuard::acquire());
                    }
                    let _ = tx_ev.send(UiCommand::WindowVisibility(true));
                });
            } else if is_deep_link_arg(&msg) {
                let _ = tx_si.send(UiCommand::DeepLinkImport(msg));
                let _ = win_si.upgrade_in_event_loop(move |win| {
                    show_main_window(&win, &shown_ev);
                    if win.global::<AppData>().get_settings_high_refresh_rate()
                        && let Ok(mut guard) = hr_ev.lock()
                        && guard.is_none()
                    {
                        *guard = Some(HighResTimerGuard::acquire());
                    }
                    let _ = tx_ev.send(UiCommand::WindowVisibility(true));
                });
            }
        });
    }
    if let Some(link) = deep_link_arg {
        let _ = tx.send(UiCommand::DeepLinkImport(link));
    }

    // Debounced OS physical network interface change watcher (Wi-Fi / Ethernet / hotspot switches).
    let net_watcher = {
        let tx_nw = tx.clone();
        NetworkChangeWatcher::start(move || {
            let _ = tx_nw.send(UiCommand::NetworkInterfaceChanged);
        })
    };

    let hotkey_slot: Rc<RefCell<Option<GlobalHotkeyGuard>>> = Rc::new(RefCell::new(None));
    if start_hidden {
        let _ = tx.send(UiCommand::WindowVisibility(false));
    } else {
        show_main_window(&window, &main_initial_shown);
    }

    let hook_timer = start_hwnd_hook_timer(
        &window,
        &hero_size,
        &tx,
        &hook_slot,
        &hotkey_slot,
        initial_settings.global_hotkey_enabled,
    );

    slint::run_event_loop_until_quit()?;

    TRAY_DISMISS_HOOK.with(|cell| {
        *cell.borrow_mut() = None;
    });
    drop(net_watcher);
    drop(single_instance);
    drop(hotkey_slot);
    drop(halftone_timer);
    drop(hook_timer);
    drop(hook_slot);
    drop(high_res_slot);
    let _ = tx.send(UiCommand::Shutdown);
    let _ = bg_handle.join();
    drop(win_tray);
    Ok(())
}

fn apply_initial_window_visuals(
    window: &AppWindow,
    initial_settings: &twine_core::model::AppSettings,
) -> (u8, u8, u8) {
    let mode = initial_settings.resolved_theme_mode(is_windows_dark_theme());
    let dark = mode.is_dark();
    let oled = mode.is_oled();
    let material_idx = initial_settings.window_material.to_index();
    let accent = initial_settings.accent_color;
    let accent_rgb = accent.rgb(dark);
    let refresh_hz = i32::try_from(primary_monitor_refresh_hz()).unwrap_or(60);

    {
        let theme = window.global::<Theme>();
        theme.set_theme_mode(mode.to_index());
        theme.set_window_material(material_idx);
        theme.set_dark_mode(dark);
        theme.set_accent_idx(accent.to_index());
        theme.set_reduce_motion(!are_windows_animations_enabled());
    }
    {
        let scale = window.window().scale_factor().max(1.0);
        let (ht_img, ht_w, ht_h) = render_halftone_bg_ex(600.0, 640.0, scale, dark, oled);
        let data = window.global::<AppData>();
        data.set_cores_version(
            format!("sing-box {SING_BOX_VERSION} · Xray {XRAY_CORE_VERSION}").into(),
        );
        data.set_display_refresh_hz(refresh_hz);
        data.set_settings_high_refresh_rate(initial_settings.high_refresh_rate);
        data.set_settings_show_traffic_sparkline(initial_settings.show_traffic_sparkline);
        data.set_settings_show_exit_ip_pill(initial_settings.show_exit_ip_pill);
        data.set_halftone_bg(ht_img);
        data.set_halftone_logical_w(ht_w);
        data.set_halftone_logical_h(ht_h);
        data.set_dial_ticks(render_dial_ticks(
            DialState::Disconnected,
            dark,
            accent_rgb,
            scale,
        ));
    }
    accent_rgb
}

fn wire_close_handler(
    window: &AppWindow,
    tray: &TrayApp,
    tx: &mpsc::UnboundedSender<UiCommand>,
    high_res_slot: &Arc<Mutex<Option<HighResTimerGuard>>>,
    tray_visible: &Arc<AtomicBool>,
    tray_reveal_gen: &Arc<AtomicU64>,
) {
    let hide_tx = tx.clone();
    let win_weak_close = window.as_weak();
    let tray_weak_close = tray.as_weak();
    let high_res_close = Arc::clone(high_res_slot);
    let vis_close = Arc::clone(tray_visible);
    let gen_close = Arc::clone(tray_reveal_gen);
    window.window().on_close_requested(move || {
        let minimize = win_weak_close
            .upgrade()
            .is_some_and(|w| w.global::<AppData>().get_settings_minimize_to_tray());
        if minimize {
            if let Ok(mut g) = high_res_close.lock() {
                *g = None;
            }
            if let Some(w) = win_weak_close.upgrade() {
                w.set_window_revealed(false);
            }
            let _ = hide_tx.send(UiCommand::WindowVisibility(false));
            slint::CloseRequestResponse::HideWindow
        } else {
            if let Ok(mut g) = high_res_close.lock() {
                *g = None;
            }
            let _ = hide_tx.send(UiCommand::Shutdown);
            if let Some(t) = tray_weak_close.upgrade() {
                hide_tray_flyout(&t, &vis_close, &gen_close);
            }
            let _ = slint::quit_event_loop();
            slint::CloseRequestResponse::HideWindow
        }
    });
}

fn start_hwnd_hook_timer(
    window: &AppWindow,
    hero_size: &Rc<Cell<(f32, f32)>>,
    tx: &mpsc::UnboundedSender<UiCommand>,
    hook_slot: &Rc<RefCell<Option<XButtonHook>>>,
    hotkey_slot: &Rc<RefCell<Option<GlobalHotkeyGuard>>>,
    register_hotkey: bool,
) -> Rc<slint::Timer> {
    let hook_timer = Rc::new(slint::Timer::default());
    let hook_timer_weak = Rc::downgrade(&hook_timer);
    let win_weak = window.as_weak();
    let slot = Rc::clone(hook_slot);
    let hk_slot = Rc::clone(hotkey_slot);
    let hero_sz = Rc::clone(hero_size);
    let tx_cb = tx.clone();
    hook_timer.start(
        slint::TimerMode::Repeated,
        std::time::Duration::from_millis(120),
        move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            if let Some(hwnd_raw) = extract_win32_hwnd(&win) {
                let already_attached = slot
                    .borrow()
                    .as_ref()
                    .is_some_and(|h| h.raw_hwnd() == hwnd_raw);
                if !already_attached {
                    let theme = win.global::<Theme>();
                    let is_dark = theme.get_dark_mode();
                    let is_oled = theme.get_oled_mode();
                    let material_idx = theme.get_window_material();
                    let new_hook = install_xbutton_hook_for_hwnd(hwnd_raw, &win, &tx_cb);
                    if let Some(ref h) = new_hook {
                        let bgr = if material_idx != 0 {
                            0x0000_0000
                        } else {
                            canvas_color_bgr(is_dark, is_oled)
                        };
                        h.set_erase_color(bgr);
                    }
                    *slot.borrow_mut() = new_hook;
                    if register_hotkey {
                        *hk_slot.borrow_mut() =
                            GlobalHotkeyGuard::register_toggle_connect(hwnd_raw);
                    }
                    set_window_material(hwnd_raw, material_idx, is_dark, is_oled);
                    let (hw, hh) = hero_sz.get();
                    refresh_halftone_for_window(&win, hw, hh);
                    if let Some(timer) = hook_timer_weak.upgrade() {
                        timer.stop();
                    }
                }
            }
        },
    );
    hook_timer
}

fn wire_navigation_callbacks(window: &AppWindow, history: &Rc<RefCell<NavHistory>>) {
    {
        let h = Rc::clone(history);
        window.on_nav_changed(move |tab, routing_page| {
            h.borrow_mut().push(NavLocation::new(tab, routing_page));
        });
    }
    {
        let h = Rc::clone(history);
        let win_weak = window.as_weak();
        window.on_nav_back(move || {
            apply_history_step(&win_weak, &h, NavHistory::go_back);
        });
    }
    {
        let h = Rc::clone(history);
        let win_weak = window.as_weak();
        window.on_nav_forward(move || {
            apply_history_step(&win_weak, &h, NavHistory::go_forward);
        });
    }
}

fn apply_history_step(
    win_weak: &slint::Weak<AppWindow>,
    history: &Rc<RefCell<NavHistory>>,
    step: fn(&mut NavHistory) -> Option<NavLocation>,
) {
    let target = step(&mut history.borrow_mut());
    if let (Some(loc), Some(win)) = (target, win_weak.upgrade()) {
        history.borrow_mut().set_restoring(true);
        win.set_active_tab(loc.tab);
        win.set_routing_sub_page(if loc.tab == 1 { loc.routing_page } else { 0 });
        win.set_sub_sub_page(if loc.tab == 6 { loc.routing_page } else { 0 });
        if loc.tab == 2 {
            win.set_activity_sub_tab(loc.routing_page);
        }
        win.set_settings_show_global_auto(loc.tab == 5 && loc.routing_page == 1);
        win.set_settings_show_raw_json(loc.tab == 5 && loc.routing_page == 2);
        history.borrow_mut().set_restoring(false);
    }
}

fn extract_win32_hwnd<T: ComponentHandle>(window: &T) -> Option<isize> {
    let handle = window.window().window_handle();
    let raw = handle.window_handle().ok()?;
    let RawWindowHandle::Win32(win32) = raw.as_raw() else {
        return None;
    };
    Some(win32.hwnd.get())
}

fn install_xbutton_hook_for_hwnd(
    hwnd_raw: isize,
    window: &AppWindow,
    tx: &mpsc::UnboundedSender<UiCommand>,
) -> Option<XButtonHook> {
    let win_weak = window.as_weak();
    let cleanup_dir = app_data_dir();
    let tx_resume = tx.clone();
    let tx_hk = tx.clone();
    // SAFETY: `hwnd_raw` is the live top-level Win32 window returned by Slint on this UI thread;
    // the returned hook is stored on the UI thread and dropped before exit.
    unsafe {
        XButtonHook::install_full(
            hwnd_raw,
            move |button| {
                if let Some(win) = win_weak.upgrade() {
                    match button {
                        MouseNavButton::Back => win.invoke_nav_back(),
                        MouseNavButton::Forward => win.invoke_nav_forward(),
                    }
                }
            },
            Some(move || {
                run_emergency_cleanup(&cleanup_dir);
            }),
            Some(move || {
                let _ = tx_resume.send(UiCommand::PowerResume);
            }),
            Some(move |id| {
                if id == TOGGLE_CONNECT_HOTKEY_ID {
                    let _ = tx_hk.send(UiCommand::ToggleConnect);
                }
            }),
        )
    }
}

fn refresh_halftone_for_window(win: &AppWindow, logical_w: f32, logical_h: f32) {
    if logical_w < 100.0 || logical_h < 100.0 {
        return;
    }
    let scale = win.window().scale_factor().max(1.0);
    let theme = win.global::<Theme>();
    let dark = theme.get_dark_mode();
    let oled = theme.get_oled_mode();
    let (img, exact_w, exact_h) = render_halftone_bg_ex(logical_w, logical_h, scale, dark, oled);
    let data = win.global::<AppData>();
    data.set_halftone_bg(img);
    data.set_halftone_logical_w(exact_w);
    data.set_halftone_logical_h(exact_h);
}

fn hide_tray_flyout(tray: &TrayApp, vis: &AtomicBool, reveal_gen: &AtomicU64) {
    reveal_gen.fetch_add(1, Ordering::Relaxed);
    vis.store(false, Ordering::Relaxed);
    tray.set_flyout_revealed(false);
    let _ = tray.hide();
}

fn trigger_tray_reveal(tray: &TrayApp, reveal_gen: &Arc<AtomicU64>) {
    let rev_gen = reveal_gen.fetch_add(1, Ordering::Relaxed) + 1;
    let weak = tray.as_weak();
    let gen_ref = Arc::clone(reveal_gen);
    slint::Timer::single_shot(std::time::Duration::from_millis(16), move || {
        if gen_ref.load(Ordering::Relaxed) == rev_gen
            && let Some(t) = weak.upgrade()
        {
            t.set_flyout_revealed(true);
        }
    });
}

fn trigger_window_reveal(win: &AppWindow) {
    let weak = win.as_weak();
    slint::Timer::single_shot(std::time::Duration::from_millis(16), move || {
        if let Some(w) = weak.upgrade() {
            w.set_window_revealed(true);
        }
    });
}

/// Shows the main window with zero Win32 white startup flash across Solid, OLED, Light, and Mica modes.
///
/// Uses a temporary thread-local `WH_CBT` (`HCBT_CREATEWND`) guard around the very first `win.show()`
/// so the HWND is cloaked via `DWMWA_CLOAK` and configured with the matching theme titlebar/material
/// *at birth* (before `ShowWindow` can ever composite a white frame onto the screen). Lifts the cloak
/// only after the first Slint frame finishes rendering (`RenderingState::AfterRendering`) and
/// `DwmFlush()` confirms composition, with a 350 ms safety fallback timer.
fn show_main_window(win: &AppWindow, initial_shown: &Arc<AtomicBool>) {
    win.set_window_revealed(false);

    if initial_shown.swap(true, Ordering::AcqRel) {
        let _ = win.show();
        if let Some(hwnd) = extract_win32_hwnd(win) {
            bring_window_to_front(hwnd);
        }
        trigger_window_reveal(win);
        return;
    }

    let theme = win.global::<Theme>();
    let dark = theme.get_dark_mode();
    let oled = theme.get_oled_mode();
    let material_idx = theme.get_window_material();
    let mica = material_idx != 0;

    // Cloak the HWND *before* winit creates & shows it!
    let cloak_guard = CreateCloakGuard::install(material_idx, dark, oled);
    let _ = win.show();
    let captured = cloak_guard.captured_hwnd();
    drop(cloak_guard);

    let Some(hwnd) = extract_win32_hwnd(win).or(captured) else {
        trigger_window_reveal(win);
        return;
    };
    set_window_cloaked(hwnd, true);
    set_window_material(hwnd, material_idx, dark, oled);
    paint_window_background_ex(hwnd, dark, oled, mica);
    win.window().request_redraw();

    let uncloaked = Arc::new(AtomicBool::new(false));
    let rendered_frames = Arc::new(AtomicU64::new(0));
    let uncloak_render = Arc::clone(&uncloaked);
    let frames_render = Arc::clone(&rendered_frames);
    let weak_render = win.as_weak();
    let notifier_ok = win
        .window()
        .set_rendering_notifier(move |state, _| {
            if matches!(state, slint::RenderingState::AfterRendering)
                && frames_render.fetch_add(1, Ordering::AcqRel) >= 1
                && !uncloak_render.swap(true, Ordering::AcqRel)
            {
                let weak_ui = weak_render.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    dwm_flush();
                    set_window_cloaked(hwnd, false);
                    bring_window_to_front(hwnd);
                    if let Some(w) = weak_ui.upgrade() {
                        trigger_window_reveal(&w);
                    }
                });
            }
        })
        .is_ok();

    let fallback_ms = if notifier_ok { 350 } else { 48 };
    let uncloak_fb = Arc::clone(&uncloaked);
    let weak_fb = win.as_weak();
    slint::Timer::single_shot(Duration::from_millis(fallback_ms), move || {
        if !uncloak_fb.swap(true, Ordering::AcqRel) {
            dwm_flush();
            set_window_cloaked(hwnd, false);
            bring_window_to_front(hwnd);
            if let Some(w) = weak_fb.upgrade() {
                trigger_window_reveal(&w);
            }
        }
    });
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn wire_tray_callbacks(
    tray: &TrayApp,
    window: &AppWindow,
    tx: &mpsc::UnboundedSender<UiCommand>,
    high_res_slot: &Arc<Mutex<Option<HighResTimerGuard>>>,
    tray_visible: &Arc<AtomicBool>,
    tray_reveal_gen: &Arc<AtomicU64>,
    connect_cancel: &SharedConnectCancel,
    main_initial_shown: &Arc<AtomicBool>,
) {
    {
        let win_weak = window.as_weak();
        let tray_weak = tray.as_weak();
        let tx = tx.clone();
        let high_res = Arc::clone(high_res_slot);
        let vis = Arc::clone(tray_visible);
        let rev_gen = Arc::clone(tray_reveal_gen);
        let shown = Arc::clone(main_initial_shown);
        tray.on_open_window(move || {
            if let Some(t) = tray_weak.upgrade() {
                hide_tray_flyout(&t, &vis, &rev_gen);
            } else {
                vis.store(false, Ordering::Relaxed);
            }
            if let Some(win) = win_weak.upgrade() {
                show_main_window(&win, &shown);
                if win.global::<AppData>().get_settings_high_refresh_rate()
                    && let Ok(mut guard) = high_res.lock()
                    && guard.is_none()
                {
                    *guard = Some(HighResTimerGuard::acquire());
                }
                let _ = tx.send(UiCommand::WindowVisibility(true));
            }
        });
    }
    {
        let tray_weak = tray.as_weak();
        let vis = Arc::clone(tray_visible);
        let rev_gen = Arc::clone(tray_reveal_gen);
        tray.on_request_hide(move || {
            if let Some(t) = tray_weak.upgrade() {
                hide_tray_flyout(&t, &vis, &rev_gen);
            } else {
                vis.store(false, Ordering::Relaxed);
            }
        });
    }
    {
        let tx = tx.clone();
        tray.on_filter_changed(move |filter| {
            let _ = tx.send(UiCommand::SetTrayFilter(filter.to_string()));
        });
    }
    {
        let tx = tx.clone();
        tray.on_toggle_connect(move || {
            let _ = tx.send(UiCommand::ToggleConnect);
        });
    }
    {
        let cc = Arc::clone(connect_cancel);
        let win_weak = window.as_weak();
        let tray_weak = tray.as_weak();
        let tx = tx.clone();
        tray.on_cancel_connect(move || {
            if cc.request_cancel() {
                if let Some(w) = win_weak.upgrade() {
                    let data = w.global::<AppData>();
                    data.set_is_cancelling(true);
                    data.set_connection_state("Stopping...".into());
                }
                if let Some(t) = tray_weak.upgrade() {
                    t.set_is_cancelling(true);
                    t.set_status_text("Stopping...".into());
                }
            }
            let _ = tx.send(UiCommand::CancelConnect);
        });
    }
    {
        let tx = tx.clone();
        tray.on_set_proxy_mode(move |mode| {
            let _ = tx.send(UiCommand::SetProxyMode(mode));
        });
    }
    {
        let tx = tx.clone();
        tray.on_select_node(move |id| {
            let _ = tx.send(UiCommand::SelectNode(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        tray.on_activate_routing_profile(move |id| {
            let _ = tx.send(UiCommand::ActivateRoutingProfile(id.to_string()));
        });
    }
    {
        let tray_weak = tray.as_weak();
        let vis = Arc::clone(tray_visible);
        let rev_gen = Arc::clone(tray_reveal_gen);
        let tx = tx.clone();
        tray.on_quit_app(move || {
            let _ = tx.send(UiCommand::Shutdown);
            if let Some(t) = tray_weak.upgrade() {
                hide_tray_flyout(&t, &vis, &rev_gen);
            } else {
                vis.store(false, Ordering::Relaxed);
            }
            let _ = slint::quit_event_loop();
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn wire_ui_callbacks(
    window: &AppWindow,
    tray: &TrayApp,
    tx: &mpsc::UnboundedSender<UiCommand>,
    hero_size: &Rc<Cell<(f32, f32)>>,
    halftone_timer: &Rc<slint::Timer>,
    high_res_slot: &Arc<Mutex<Option<HighResTimerGuard>>>,
    cancel_handle: &SharedCancelHandle,
    connect_cancel: &SharedConnectCancel,
    hook_slot: &Rc<RefCell<Option<XButtonHook>>>,
) {
    let logic = window.global::<Logic>();
    wire_core_and_diag_callbacks(
        &logic,
        window,
        tray,
        tx,
        hero_size,
        halftone_timer,
        high_res_slot,
        cancel_handle,
        connect_cancel,
        hook_slot,
    );
    wire_routing_profile_callbacks(&logic, tx);
    wire_rule_editor_callbacks(&logic, tx);
    wire_routing_and_raw_callbacks(&logic, tx);
    wire_settings_callbacks(&logic, tx);
}

#[allow(clippy::too_many_arguments)]
fn wire_core_and_diag_callbacks(
    logic: &Logic<'_>,
    window: &AppWindow,
    tray: &TrayApp,
    tx: &mpsc::UnboundedSender<UiCommand>,
    hero_size: &Rc<Cell<(f32, f32)>>,
    halftone_timer: &Rc<slint::Timer>,
    high_res_slot: &Arc<Mutex<Option<HighResTimerGuard>>>,
    cancel_handle: &SharedCancelHandle,
    connect_cancel: &SharedConnectCancel,
    hook_slot: &Rc<RefCell<Option<XButtonHook>>>,
) {
    {
        let ch = std::sync::Arc::clone(cancel_handle);
        logic.on_cancel_probe(move || {
            if let Ok(guard) = ch.lock()
                && let Some(sender) = guard.as_ref()
            {
                let _ = sender.send(true);
            }
        });
    }
    {
        let cc = Arc::clone(connect_cancel);
        let win_weak = window.as_weak();
        let tray_weak = tray.as_weak();
        let tx = tx.clone();
        logic.on_cancel_connect(move || {
            if cc.request_cancel() {
                if let Some(w) = win_weak.upgrade() {
                    let data = w.global::<AppData>();
                    data.set_is_cancelling(true);
                    data.set_connection_state("Stopping...".into());
                }
                if let Some(t) = tray_weak.upgrade() {
                    t.set_is_cancelling(true);
                    t.set_status_text("Stopping...".into());
                }
            }
            let _ = tx.send(UiCommand::CancelConnect);
        });
    }
    macro_rules! bind {
        ($method:ident, $cmd:expr) => {{
            let tx = tx.clone();
            logic.$method(move || {
                let _ = tx.send($cmd);
            });
        }};
    }

    bind!(on_toggle_connect, UiCommand::ToggleConnect);
    bind!(on_paste_import, UiCommand::PasteImport);
    bind!(on_refresh_subscription, UiCommand::RefreshSubscription);
    bind!(on_probe_tcp_all, UiCommand::ProbeTcpAll);
    bind!(on_probe_url_all, UiCommand::ProbeUrlAll);
    bind!(on_clear_logs, UiCommand::ClearLogs);
    bind!(on_copy_all_logs, UiCommand::CopyAllLogs);
    bind!(on_save_diagnostics, UiCommand::SaveDiagnostics);
    bind!(on_dismiss_error, UiCommand::DismissError);

    {
        let tx = tx.clone();
        logic.on_set_logs_source_filter(move |idx| {
            let _ = tx.send(UiCommand::SetLogsSourceFilter(idx));
        });
    }
    {
        let tx = tx.clone();
        logic.on_copy_connection_text(move |text| {
            let _ = tx.send(UiCommand::CopyConnectionText(text.to_string()));
        });
    }
    bind!(on_close_all_connections, UiCommand::CloseAllConnections);
    bind!(on_install_service, UiCommand::InstallService);
    bind!(on_uninstall_service, UiCommand::UninstallService);
    bind!(on_refresh_service_status, UiCommand::RefreshServiceStatus);
    bind!(on_scan_network_traces, UiCommand::ScanNetworkTraces);
    bind!(on_clean_network_traces, UiCommand::CleanNetworkTraces);

    wire_mode_and_sub_callbacks(logic, tx);
    wire_connection_and_theme_callbacks(
        logic,
        window,
        tray,
        tx,
        hero_size,
        halftone_timer,
        high_res_slot,
        hook_slot,
    );
}

fn wire_mode_and_sub_callbacks(logic: &Logic<'_>, tx: &mpsc::UnboundedSender<UiCommand>) {
    {
        let tx = tx.clone();
        logic.on_select_node(move |id| {
            let _ = tx.send(UiCommand::SelectNode(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_nodes_filter(move |filter| {
            let _ = tx.send(UiCommand::SetNodesFilter(filter.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_proxy_mode(move |mode| {
            let _ = tx.send(UiCommand::SetProxyMode(mode));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_core_mode(move |mode| {
            let _ = tx.send(UiCommand::SetCoreMode(mode));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_inbound_mode(move |mode| {
            let _ = tx.send(UiCommand::SetInboundMode(mode));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_tun_dns_mode(move |mode| {
            let _ = tx.send(UiCommand::SetTunDnsMode(mode));
        });
    }
    {
        let tx = tx.clone();
        logic.on_import_input(move |input| {
            let _ = tx.send(UiCommand::ImportInput(input.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_refresh_sub_by_id(move |id| {
            let _ = tx.send(UiCommand::RefreshSubById(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_toggle_sub_collapsed(move |id| {
            let _ = tx.send(UiCommand::ToggleSubCollapsed(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_connections_filter(move |filter| {
            let _ = tx.send(UiCommand::SetConnectionsFilter(filter.to_string()));
        });
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn wire_connection_and_theme_callbacks(
    logic: &Logic<'_>,
    window: &AppWindow,
    tray: &TrayApp,
    tx: &mpsc::UnboundedSender<UiCommand>,
    hero_size: &Rc<Cell<(f32, f32)>>,
    halftone_timer: &Rc<slint::Timer>,
    high_res_slot: &Arc<Mutex<Option<HighResTimerGuard>>>,
    hook_slot: &Rc<RefCell<Option<XButtonHook>>>,
) {
    {
        let tx = tx.clone();
        logic.on_close_connection(move |id| {
            let _ = tx.send(UiCommand::CloseConnection(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        let win_weak = window.as_weak();
        let tray_weak = tray.as_weak();
        let hero_sz = Rc::clone(hero_size);
        let hslot = Rc::clone(hook_slot);
        logic.on_theme_changed(move |dark| {
            let mode_idx = if dark { 0 } else { 2 };
            if let Some(win) = win_weak.upgrade() {
                let theme = win.global::<Theme>();
                theme.set_theme_mode(mode_idx);
                theme.set_dark_mode(dark);
                let material_idx = theme.get_window_material();
                if let Some(hwnd) = extract_win32_hwnd(&win) {
                    set_window_material(hwnd, material_idx, dark, false);
                }
                if let Some(ref h) = *hslot.borrow() {
                    h.set_erase_color(if material_idx != 0 {
                        0x0000_0000
                    } else {
                        canvas_color_bgr(dark, false)
                    });
                }
                let (hw, hh) = hero_sz.get();
                refresh_halftone_for_window(&win, hw, hh);
            }
            if let Some(t) = tray_weak.upgrade() {
                let th = t.global::<Theme>();
                th.set_theme_mode(mode_idx);
                th.set_dark_mode(dark);
                if let Some(hwnd) = extract_win32_hwnd(&t) {
                    configure_tray_flyout_hwnd_ex(hwnd, dark, false);
                }
            }
            let _ = tx.send(UiCommand::ThemeModeChanged(mode_idx));
        });
    }
    {
        let tx = tx.clone();
        let win_weak = window.as_weak();
        let tray_weak = tray.as_weak();
        let hero_sz = Rc::clone(hero_size);
        let hslot = Rc::clone(hook_slot);
        logic.on_theme_mode_changed(move |mode_idx| {
            let dark = mode_idx != 2;
            let oled = mode_idx == 1;
            if let Some(win) = win_weak.upgrade() {
                let theme = win.global::<Theme>();
                theme.set_theme_mode(mode_idx);
                theme.set_dark_mode(dark);
                let material_idx = theme.get_window_material();
                if let Some(hwnd) = extract_win32_hwnd(&win) {
                    set_window_material(hwnd, material_idx, dark, oled);
                }
                if let Some(ref h) = *hslot.borrow() {
                    h.set_erase_color(if material_idx != 0 {
                        0x0000_0000
                    } else {
                        canvas_color_bgr(dark, oled)
                    });
                }
                let (hw, hh) = hero_sz.get();
                refresh_halftone_for_window(&win, hw, hh);
            }
            if let Some(t) = tray_weak.upgrade() {
                let th = t.global::<Theme>();
                th.set_theme_mode(mode_idx);
                th.set_dark_mode(dark);
                if let Some(hwnd) = extract_win32_hwnd(&t) {
                    configure_tray_flyout_hwnd_ex(hwnd, dark, oled);
                }
            }
            let _ = tx.send(UiCommand::ThemeModeChanged(mode_idx));
        });
    }
    {
        let tx = tx.clone();
        let win_weak = window.as_weak();
        let tray_weak = tray.as_weak();
        let hslot = Rc::clone(hook_slot);
        logic.on_window_material_changed(move |material_idx| {
            if let Some(win) = win_weak.upgrade() {
                let theme = win.global::<Theme>();
                theme.set_window_material(material_idx);
                let dark = theme.get_dark_mode();
                let oled = theme.get_oled_mode();
                if let Some(hwnd) = extract_win32_hwnd(&win) {
                    set_window_material(hwnd, material_idx, dark, oled);
                }
                if let Some(ref h) = *hslot.borrow() {
                    h.set_erase_color(if material_idx != 0 {
                        0x0000_0000
                    } else {
                        canvas_color_bgr(dark, oled)
                    });
                }
            }
            if let Some(t) = tray_weak.upgrade() {
                t.global::<Theme>().set_window_material(material_idx);
            }
            let _ = tx.send(UiCommand::WindowMaterialChanged(material_idx));
        });
    }
    {
        let tx = tx.clone();
        logic.on_check_exit_ip(move || {
            let _ = tx.send(UiCommand::CheckExitIp);
        });
    }
    {
        let tx = tx.clone();
        logic.on_clear_exit_ip(move || {
            let _ = tx.send(UiCommand::ClearExitIp);
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_show_traffic_sparkline(move |v| {
            let _ = tx.send(UiCommand::SetShowTrafficSparkline(v));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_show_exit_ip_pill(move |v| {
            let _ = tx.send(UiCommand::SetShowExitIpPill(v));
        });
    }
    {
        let tx = tx.clone();
        logic.on_toggle_favorite_node(move |sub_id, node_id| {
            let _ = tx.send(UiCommand::ToggleFavoriteNode {
                sub_id: sub_id.to_string(),
                node_id: node_id.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_toggle_favorites_collapsed(move || {
            let _ = tx.send(UiCommand::ToggleFavoritesCollapsed);
        });
    }
    {
        let tx = tx.clone();
        logic.on_test_route(move |q| {
            let _ = tx.send(UiCommand::TestRoute(q.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_quick_add_conn_rule(move |kind, value, action| {
            let _ = tx.send(UiCommand::QuickAddConnRule {
                kind: kind.to_string(),
                value: value.to_string(),
                action,
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_refresh_command_palette(move |q| {
            let _ = tx.send(UiCommand::RefreshCommandPalette(q.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_run_command_palette(move |id| {
            let _ = tx.send(UiCommand::RunCommandPalette(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        let tray_weak = tray.as_weak();
        logic.on_accent_changed(move |idx| {
            if let Some(t) = tray_weak.upgrade() {
                t.global::<Theme>().set_accent_idx(idx);
            }
            let _ = tx.send(UiCommand::AccentChanged(idx));
        });
    }
    {
        let tx = tx.clone();
        let high_res = Arc::clone(high_res_slot);
        logic.on_set_high_refresh_rate(move |enabled| {
            if enabled {
                if let Ok(mut guard) = high_res.lock()
                    && guard.is_none()
                {
                    *guard = Some(HighResTimerGuard::acquire());
                }
            } else if let Ok(mut guard) = high_res.lock() {
                *guard = None;
            }
            let _ = tx.send(UiCommand::SetHighRefreshRate(enabled));
        });
    }
    {
        let win_weak = window.as_weak();
        let hero_sz = Rc::clone(hero_size);
        let _ = halftone_timer;
        logic.on_hero_size_changed(move |w, h| {
            if w < 100.0 || h < 100.0 {
                return;
            }
            let (_prev_w, prev_h) = hero_sz.get();
            hero_sz.set((w, h));
            // Width is GPU-tiled with ImageTiling.repeat (0 ms, never leaves gaps).
            // Only rebuild the narrow 1-pitch strip when height actually changes.
            if (h - prev_h).abs() < 1.0 {
                return;
            }
            if let Some(win) = win_weak.upgrade() {
                refresh_halftone_for_window(&win, w, h);
            }
        });
    }
}

fn wire_routing_profile_callbacks(logic: &Logic<'_>, tx: &mpsc::UnboundedSender<UiCommand>) {
    {
        let tx = tx.clone();
        logic.on_open_routing_profile(move |id| {
            let _ = tx.send(UiCommand::OpenRoutingProfile(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_activate_routing_profile(move |id| {
            let _ = tx.send(UiCommand::ActivateRoutingProfile(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_create_routing_profile(move || {
            let _ = tx.send(UiCommand::CreateRoutingProfile);
        });
    }
    {
        let tx = tx.clone();
        logic.on_install_routing_preset(move |id| {
            let _ = tx.send(UiCommand::InstallRoutingPreset(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_reset_routing_profile_geo(move |id| {
            let _ = tx.send(UiCommand::ResetRoutingProfileGeo(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_save_routing_profile(
            move |id, name, geosite_srs, geoip_srs, geosite_dat, geoip_dat| {
                let _ = tx.send(UiCommand::SaveRoutingProfile {
                    id: id.to_string(),
                    form: RoutingProfileForm {
                        name: name.to_string(),
                        geosite_srs_url: geosite_srs.to_string(),
                        geoip_srs_url: geoip_srs.to_string(),
                        geosite_dat_url: geosite_dat.to_string(),
                        geoip_dat_url: geoip_dat.to_string(),
                    },
                });
            },
        );
    }
    {
        let tx = tx.clone();
        logic.on_delete_routing_profile(move |id| {
            let _ = tx.send(UiCommand::DeleteRoutingProfile(id.to_string()));
        });
    }
}

fn wire_rule_editor_callbacks(logic: &Logic<'_>, tx: &mpsc::UnboundedSender<UiCommand>) {
    {
        let tx = tx.clone();
        logic.on_create_empty_rule(move |action| {
            let _ = tx.send(UiCommand::CreateEmptyRule(action));
        });
    }
    {
        let tx = tx.clone();
        logic.on_select_rule(move |id| {
            let _ = tx.send(UiCommand::SelectRule(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_rename_rule(move |id, name| {
            let _ = tx.send(UiCommand::RenameRule {
                id: id.to_string(),
                name: name.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_rule_action(move |id, action| {
            let _ = tx.send(UiCommand::SetRuleAction {
                id: id.to_string(),
                action,
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_rules_filter(move |filter| {
            let _ = tx.send(UiCommand::SetRulesFilter(filter.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_update_rule_entry_draft(move |kind, draft| {
            let _ = tx.send(UiCommand::UpdateRuleEntryDraft {
                kind: kind.to_string(),
                draft: draft.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_add_rule_entries(move |rule_id, kind, raw| {
            let _ = tx.send(UiCommand::AddRuleEntries {
                rule_id: rule_id.to_string(),
                kind: kind.to_string(),
                raw: raw.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_add_quick_rule_entry(move |rule_id, kind, value| {
            let _ = tx.send(UiCommand::AddQuickRuleEntry {
                rule_id: rule_id.to_string(),
                kind: kind.to_string(),
                value: value.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_remove_rule_entry(move |rule_id, kind, value| {
            let _ = tx.send(UiCommand::RemoveRuleEntry {
                rule_id: rule_id.to_string(),
                kind: kind.to_string(),
                value: value.to_string(),
            });
        });
    }
}

fn wire_routing_and_raw_callbacks(logic: &Logic<'_>, tx: &mpsc::UnboundedSender<UiCommand>) {
    {
        let tx = tx.clone();
        logic.on_toggle_final_action(move || {
            let _ = tx.send(UiCommand::ToggleFinalAction);
        });
    }
    {
        let tx = tx.clone();
        logic.on_refresh_raw_preview(move || {
            let _ = tx.send(UiCommand::RefreshRawPreview);
        });
    }
    {
        let tx = tx.clone();
        logic.on_validate_raw_preview(move || {
            let _ = tx.send(UiCommand::ValidateRawPreview);
        });
    }
    {
        let tx = tx.clone();
        logic.on_toggle_preset(move |tag| {
            let _ = tx.send(UiCommand::TogglePreset(tag.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_add_rule(move |name, action, matcher, values| {
            let _ = tx.send(UiCommand::AddRule {
                name: name.to_string(),
                action,
                matcher,
                values: values.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_toggle_rule(move |id| {
            let _ = tx.send(UiCommand::ToggleRule(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_move_rule(move |id, delta| {
            let _ = tx.send(UiCommand::MoveRule {
                id: id.to_string(),
                delta,
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_delete_rule(move |id| {
            let _ = tx.send(UiCommand::DeleteRule(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_refresh_processes(move |filter| {
            let _ = tx.send(UiCommand::RefreshProcesses(filter.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_download_asset(move |tag| {
            let _ = tx.send(UiCommand::DownloadAsset(tag.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_copy_raw_json(move |which| {
            let _ = tx.send(UiCommand::CopyRawJson(which));
        });
    }
}

fn wire_settings_callbacks(logic: &Logic<'_>, tx: &mpsc::UnboundedSender<UiCommand>) {
    {
        let tx = tx.clone();
        logic.on_save_mixed_port(move |port| {
            let _ = tx.send(UiCommand::SaveMixedPort(port.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_minimize_to_tray(move |enabled| {
            let _ = tx.send(UiCommand::SetMinimizeToTray(enabled));
        });
    }
    wire_subscription_callbacks(logic, tx);
}

fn wire_subscription_callbacks(logic: &Logic<'_>, tx: &mpsc::UnboundedSender<UiCommand>) {
    {
        let tx = tx.clone();
        logic.on_save_subscription_ua(move |ua| {
            let _ = tx.send(UiCommand::SaveSubscriptionUa(ua.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_send_hwid(move |enabled| {
            let _ = tx.send(UiCommand::SetSendHwid(enabled));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_server_sort_order(move |idx| {
            let _ = tx.send(UiCommand::SetServerSortOrder(idx));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_sub_auto_update(move |enabled| {
            let _ = tx.send(UiCommand::SetSubAutoUpdate(enabled));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_sub_auto_ping(move |enabled| {
            let _ = tx.send(UiCommand::SetSubAutoPing(enabled));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_sub_interval(move |idx| {
            let _ = tx.send(UiCommand::SetSubInterval(idx));
        });
    }
    {
        let tx = tx.clone();
        logic.on_save_sub_timeout(move |secs| {
            let _ = tx.send(UiCommand::SaveSubTimeout(secs.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_save_sub_settings(
            move |id,
                  custom_name,
                  custom_ua,
                  send_hwid,
                  interval_idx,
                  timeout_secs,
                  sort_idx,
                  auto_update_on_start,
                  auto_ping_on_start,
                  ping_type_idx,
                  ping_mode_idx,
                  ping_url,
                  ping_concurrency,
                  speed_provider_idx,
                  speed_with_ping_idx| {
                let _ = tx.send(UiCommand::SaveSubSettings {
                    id: id.to_string(),
                    custom_name: custom_name.to_string(),
                    custom_ua: custom_ua.to_string(),
                    send_hwid,
                    interval_idx,
                    timeout_secs: timeout_secs.to_string(),
                    sort_idx,
                    auto_update_on_start,
                    auto_ping_on_start,
                    ping_type_idx,
                    ping_mode_idx,
                    ping_url: ping_url.to_string(),
                    ping_concurrency: ping_concurrency.to_string(),
                    speed_provider_idx,
                    speed_with_ping_idx,
                });
            },
        );
    }
    {
        let tx = tx.clone();
        logic.on_delete_subscription(move |id| {
            let _ = tx.send(UiCommand::DeleteSubscription(id.to_string()));
        });
    }
    wire_qr_and_sub_action_callbacks(logic, tx);
    {
        let tx = tx.clone();
        logic.on_rename_subscription(move |id, name| {
            let _ = tx.send(UiCommand::RenameSubscription {
                id: id.to_string(),
                name: name.to_string(),
            });
        });
    }
    wire_obfuscation_callbacks(logic, tx);
    wire_auto_select_callbacks(logic, tx);
}

fn wire_auto_select_callbacks(logic: &Logic<'_>, tx: &mpsc::UnboundedSender<UiCommand>) {
    {
        let tx = tx.clone();
        logic.on_set_global_auto_enabled(move |enabled| {
            let _ = tx.send(UiCommand::SetGlobalAutoEnabled(enabled));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_sub_auto_enabled(move |id, enabled| {
            let _ = tx.send(UiCommand::SetSubAutoEnabled {
                id: id.to_string(),
                enabled,
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_add_auto_group(move |scope_id| {
            let _ = tx.send(UiCommand::AddAutoGroup {
                scope_id: scope_id.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_delete_auto_group(move |scope_id, group_id| {
            let _ = tx.send(UiCommand::DeleteAutoGroup {
                scope_id: scope_id.to_string(),
                group_id: group_id.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_save_auto_group(
            move |scope_id, group_id, name, icon_idx, enabled, mode_idx, keywords| {
                let _ = tx.send(UiCommand::SaveAutoGroup {
                    scope_id: scope_id.to_string(),
                    group_id: group_id.to_string(),
                    name: name.to_string(),
                    icon_idx,
                    enabled,
                    mode_idx,
                    keywords: keywords.to_string(),
                });
            },
        );
    }
    {
        let tx = tx.clone();
        logic.on_load_auto_group_editor(move |scope_id, group_id, filter| {
            let _ = tx.send(UiCommand::LoadAutoGroupEditor {
                scope_id: scope_id.to_string(),
                group_id: group_id.to_string(),
                filter: filter.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_toggle_auto_group_key(move |scope_id, group_id, key| {
            let _ = tx.send(UiCommand::ToggleAutoGroupKey {
                scope_id: scope_id.to_string(),
                group_id: group_id.to_string(),
                key: key.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_all_auto_group_keys(move |scope_id, group_id, list_all, filter| {
            let _ = tx.send(UiCommand::SetAllAutoGroupKeys {
                scope_id: scope_id.to_string(),
                group_id: group_id.to_string(),
                list_all,
                filter: filter.to_string(),
            });
        });
    }
    wire_sub_exclusion_callbacks(logic, tx);
}

fn wire_sub_exclusion_callbacks(logic: &Logic<'_>, tx: &mpsc::UnboundedSender<UiCommand>) {
    {
        let tx = tx.clone();
        logic.on_load_sub_exclusions(move |id, scope, filter| {
            let _ = tx.send(UiCommand::LoadSubExclusions {
                id: id.to_string(),
                scope,
                filter: filter.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_toggle_sub_exclusion(move |id, scope, key| {
            let _ = tx.send(UiCommand::ToggleSubExclusion {
                id: id.to_string(),
                scope,
                key: key.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_all_sub_exclusions(move |id, scope, exclude, filter| {
            let _ = tx.send(UiCommand::SetAllSubExclusions {
                id: id.to_string(),
                scope,
                exclude,
                filter: filter.to_string(),
            });
        });
    }
}

fn wire_qr_and_sub_action_callbacks(logic: &Logic<'_>, tx: &mpsc::UnboundedSender<UiCommand>) {
    {
        let tx = tx.clone();
        logic.on_import_qr_file(move || {
            let _ = tx.send(UiCommand::ImportQrFile);
        });
    }
    {
        let tx = tx.clone();
        logic.on_import_qr_screen(move || {
            let _ = tx.send(UiCommand::ImportQrScreen);
        });
    }
    {
        let tx = tx.clone();
        logic.on_copy_subscription_url(move |id| {
            let _ = tx.send(UiCommand::CopySubscriptionUrl(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_export_subscription_qr(move |id| {
            let _ = tx.send(UiCommand::ExportSubscriptionQr(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_close_qr_modal(move || {
            let _ = tx.send(UiCommand::CloseQrModal);
        });
    }
    {
        let tx = tx.clone();
        logic.on_probe_sub_by_id(move |id| {
            let _ = tx.send(UiCommand::ProbeSubById(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_probe_node_by_id(move |id| {
            let _ = tx.send(UiCommand::ProbeNodeById(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_archive_node(move |sub_id, node_id| {
            let _ = tx.send(UiCommand::ArchiveNode {
                sub_id: sub_id.to_string(),
                node_id: node_id.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_copy_node_address(move |id| {
            let _ = tx.send(UiCommand::CopyNodeAddress(id.to_string()));
        });
    }
    wire_extras_callbacks(logic, tx);
}

#[allow(clippy::too_many_lines)]
fn wire_extras_callbacks(logic: &Logic<'_>, tx: &mpsc::UnboundedSender<UiCommand>) {
    macro_rules! bind_bool {
        ($method:ident, $cmd:ident) => {{
            let tx = tx.clone();
            logic.$method(move |v| {
                let _ = tx.send(UiCommand::$cmd(v));
            });
        }};
    }
    bind_bool!(on_set_autostart, SetAutostart);
    bind_bool!(on_set_start_minimized, SetStartMinimized);
    bind_bool!(on_set_auto_connect, SetAutoConnect);
    bind_bool!(on_set_deep_links, SetDeepLinks);
    bind_bool!(on_set_kill_switch, SetKillSwitch);
    bind_bool!(on_set_global_hotkey, SetGlobalHotkey);
    {
        let tx = tx.clone();
        logic.on_save_dns_config(move |remote, direct, strategy_idx| {
            let _ = tx.send(UiCommand::SaveDnsConfig {
                remote: remote.to_string(),
                direct: direct.to_string(),
                strategy_idx,
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_retest_auto_group(move || {
            let _ = tx.send(UiCommand::RetestAutoGroup);
        });
    }
    {
        let tx = tx.clone();
        logic.on_open_node_editor(move |sub_id, node_id| {
            let _ = tx.send(UiCommand::OpenNodeEditor {
                sub_id: sub_id.to_string(),
                node_id: node_id.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_save_node_editor(move |form| {
            let _ = tx.send(UiCommand::SaveNodeEditor(form));
        });
    }
    {
        let tx = tx.clone();
        logic.on_duplicate_node(move |sub_id, node_id| {
            let _ = tx.send(UiCommand::DuplicateNode {
                sub_id: sub_id.to_string(),
                node_id: node_id.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_close_node_editor(move || {
            let _ = tx.send(UiCommand::CloseNodeEditor);
        });
    }
    {
        let tx = tx.clone();
        logic.on_open_sub_editor(move |id| {
            let _ = tx.send(UiCommand::OpenSubEditor(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_save_sub_editor(move |id, url, content| {
            let _ = tx.send(UiCommand::SaveSubEditor {
                id: id.to_string(),
                url: url.to_string(),
                content: content.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_close_sub_editor(move || {
            let _ = tx.send(UiCommand::CloseSubEditor);
        });
    }
    {
        let tx = tx.clone();
        logic.on_export_backup(move || {
            let _ = tx.send(UiCommand::ExportBackup);
        });
    }
    {
        let tx = tx.clone();
        logic.on_import_backup(move || {
            let _ = tx.send(UiCommand::ImportBackup);
        });
    }
    {
        let tx = tx.clone();
        logic.on_export_settings_only(move || {
            let _ = tx.send(UiCommand::ExportSettingsOnly);
        });
    }
    {
        let tx = tx.clone();
        logic.on_import_settings_only(move || {
            let _ = tx.send(UiCommand::ImportSettingsOnly);
        });
    }
    {
        let tx = tx.clone();
        logic.on_reset_settings_keep_data(move || {
            let _ = tx.send(UiCommand::ResetSettingsKeepData);
        });
    }
    {
        let tx = tx.clone();
        logic.on_factory_reset_all(move || {
            let _ = tx.send(UiCommand::FactoryResetAll);
        });
    }
    {
        let tx = tx.clone();
        logic.on_check_updates(move || {
            let _ = tx.send(UiCommand::CheckUpdates);
        });
    }
    {
        let tx = tx.clone();
        logic.on_open_update_url(move || {
            let _ = tx.send(UiCommand::OpenUpdateUrl);
        });
    }
    {
        let tx = tx.clone();
        logic.on_open_subscription_settings(move |id| {
            let _ = tx.send(UiCommand::OpenSubscriptionSettings(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_toggle_sub_pinned(move |id| {
            let _ = tx.send(UiCommand::ToggleSubPinned(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_speed_test_sub_by_id(move |id| {
            let _ = tx.send(UiCommand::SpeedTestSubById(id.to_string()));
        });
    }
    {
        let tx = tx.clone();
        logic.on_save_ping_defaults(
            move |ping_type_idx,
                  ping_mode_idx,
                  ping_url,
                  ping_concurrency,
                  speed_provider_idx,
                  speed_with_ping| {
                let _ = tx.send(UiCommand::SavePingDefaults {
                    ping_type_idx,
                    ping_mode_idx,
                    ping_url: ping_url.to_string(),
                    ping_concurrency: ping_concurrency.to_string(),
                    speed_provider_idx,
                    speed_with_ping,
                });
            },
        );
    }
}

fn wire_obfuscation_callbacks(logic: &Logic<'_>, tx: &mpsc::UnboundedSender<UiCommand>) {
    {
        let tx = tx.clone();
        logic.on_set_fragment_enabled(move |enabled| {
            let _ = tx.send(UiCommand::SetFragmentEnabled(enabled));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_fragment_packets(move |idx| {
            let _ = tx.send(UiCommand::SetFragmentPackets(idx));
        });
    }
    {
        let tx = tx.clone();
        logic.on_save_fragment_params(move |length, interval, max_split| {
            let _ = tx.send(UiCommand::SaveFragmentParams {
                length: length.to_string(),
                interval: interval.to_string(),
                max_split: max_split.to_string(),
            });
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_noise_enabled(move |enabled| {
            let _ = tx.send(UiCommand::SetNoiseEnabled(enabled));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_noise_type(move |idx| {
            let _ = tx.send(UiCommand::SetNoiseType(idx));
        });
    }
    {
        let tx = tx.clone();
        logic.on_set_noise_apply(move |idx| {
            let _ = tx.send(UiCommand::SetNoiseApply(idx));
        });
    }
    {
        let tx = tx.clone();
        logic.on_save_noise_params(move |packet, delay| {
            let _ = tx.send(UiCommand::SaveNoiseParams {
                packet: packet.to_string(),
                delay: delay.to_string(),
            });
        });
    }
}
