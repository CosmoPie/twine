//! Privileged Windows Service (`twine-svc.exe`) managing TUN mode (`sing-box` + tandem `xray`)
//! without requiring daily UAC elevation for `twine.exe`.

mod pipe_server;

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use twine_ipc::{PIPE_NAME, SERVICE_DISPLAY_NAME, SERVICE_NAME};
use windows::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

define_windows_service!(ffi_service_main, twine_service_main);

fn main() -> Result<()> {
    // Hardening: restrict DLL search path strictly to System32 to block DLL hijacking as SYSTEM.
    // SAFETY: `LOAD_LIBRARY_SEARCH_SYSTEM32` is a documented constant flag.
    let _ = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--install" || a == "install") {
        install_and_start_service()?;
        return Ok(());
    }
    if args.iter().any(|a| a == "--uninstall" || a == "uninstall") {
        uninstall_service()?;
        return Ok(());
    }
    if args.iter().any(|a| a == "--start" || a == "start") {
        start_existing_service()?;
        return Ok(());
    }
    if args.iter().any(|a| a == "--stop" || a == "stop") {
        stop_existing_service()?;
        return Ok(());
    }
    if args.iter().any(|a| a == "--console" || a == "console") {
        let cores = resolve_fixed_cores_dir()?;
        let stop = AtomicBool::new(false);
        pipe_server::run_pipe_server(&cores, &stop);
        return Ok(());
    }

    // Standard Windows Service Control Manager dispatch.
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .context("failed to start Windows Service dispatcher (use --console for foreground dev)")?;
    Ok(())
}

fn twine_service_main(_arguments: Vec<OsString>) {
    let _ = run_scm_service();
}

fn run_scm_service() -> Result<()> {
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_for_handler = Arc::clone(&stop_flag);

    let status_handle =
        service_control_handler::register(
            SERVICE_NAME,
            move |control_event| match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    stop_for_handler.store(true, Ordering::SeqCst);
                    // Poke the pipe so blocking `ConnectNamedPipe` wakes up immediately.
                    let _ = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(PIPE_NAME);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            },
        )?;

    let set_state = |state: ServiceState, exit_code: ServiceExitCode| {
        let controls = if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        };
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: controls,
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        });
    };

    set_state(ServiceState::StartPending, ServiceExitCode::NO_ERROR);
    let Ok(cores_dir) = resolve_fixed_cores_dir() else {
        set_state(ServiceState::Stopped, ServiceExitCode::ServiceSpecific(1));
        return Ok(());
    };

    set_state(ServiceState::Running, ServiceExitCode::NO_ERROR);
    pipe_server::run_pipe_server(&cores_dir, &stop_flag);
    set_state(ServiceState::Stopped, ServiceExitCode::NO_ERROR);
    Ok(())
}

/// Resolves the fixed cores directory strictly relative to `twine-svc.exe`.
///
/// Never trusts `TWINE_CORES_DIR`, `current_dir()`, or client-supplied paths.
/// In release builds, checks only `<exe_dir>\vendor\cores` and `<exe_dir>\cores`
/// (never walks parent ancestors like `C:\vendor\cores`).
fn resolve_fixed_cores_dir() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("resolve twine-svc.exe path")?;
    let Some(dir) = exe.parent() else {
        bail!("twine-svc.exe has no parent directory");
    };

    for candidate in [dir.join("vendor").join("cores"), dir.join("cores")] {
        if candidate.join("sing-box.exe").is_file() {
            return Ok(candidate);
        }
    }

    // Only in debug builds (`target/debug/twine-svc.exe`) allow walking up to workspace `vendor/cores`.
    #[cfg(debug_assertions)]
    {
        for ancestor in dir.ancestors().skip(1).take(3) {
            let dev_cores = ancestor.join("vendor").join("cores");
            if dev_cores.join("sing-box.exe").is_file() && ancestor.join("Cargo.toml").is_file() {
                return Ok(dev_cores);
            }
        }
    }

    bail!(
        "fixed proxy cores directory not found next to {}",
        exe.display()
    )
}

fn wait_for_service_stopped(
    service: &windows_service::service::Service,
    max_wait: Duration,
) -> bool {
    let step = Duration::from_millis(125);
    let attempts = (max_wait.as_millis() / step.as_millis()).max(1);
    for _ in 0..attempts {
        if let Ok(st) = service.query_status()
            && st.current_state == ServiceState::Stopped
        {
            return true;
        }
        std::thread::sleep(step);
    }
    false
}

fn install_and_start_service() -> Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;

    let exe_path = std::env::current_exe().context("resolve twine-svc.exe path")?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments: vec![],
        dependencies: vec![],
        account_name: None, // LocalSystem (required for Wintun TUN creation)
        account_password: None,
    };

    let service = if let Ok(existing) = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS
            | ServiceAccess::START
            | ServiceAccess::STOP
            | ServiceAccess::CHANGE_CONFIG,
    ) {
        // Stop any running older binary so the freshly built/installed service takes effect cleanly.
        if let Ok(status) = existing.query_status()
            && status.current_state != ServiceState::Stopped
        {
            let _ = existing.stop();
            let _ = wait_for_service_stopped(&existing, Duration::from_secs(6));
        }
        existing
            .change_config(&info)
            .context("failed to update TwineService configuration")?;
        existing
    } else {
        manager.create_service(
            &info,
            ServiceAccess::QUERY_STATUS
                | ServiceAccess::START
                | ServiceAccess::STOP
                | ServiceAccess::DELETE,
        )?
    };

    let status = service.query_status()?;
    if status.current_state != ServiceState::Running {
        service.start(&[] as &[OsString])?;
    }
    Ok(())
}

fn start_existing_service() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::START,
    )?;
    if service.query_status()?.current_state != ServiceState::Running {
        service.start(&[] as &[OsString])?;
    }
    Ok(())
}

fn stop_existing_service() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let Ok(service) = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP,
    ) else {
        return Ok(());
    };
    if let Ok(status) = service.query_status()
        && status.current_state != ServiceState::Stopped
    {
        let _ = service.stop();
        let _ = wait_for_service_stopped(&service, Duration::from_secs(6));
    }
    Ok(())
}

fn uninstall_service() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let Ok(service) = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) else {
        return Ok(());
    };

    if let Ok(status) = service.query_status()
        && status.current_state != ServiceState::Stopped
    {
        let _ = service.stop();
        let _ = wait_for_service_stopped(&service, Duration::from_secs(6));
    }
    service.delete()?;
    Ok(())
}
