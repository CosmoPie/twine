//! Windows IP interface change watcher (`NotifyIpInterfaceChange`) with virtual-adapter filtering
//! and debounced callback so creating/destroying Twine's Wintun adapter never triggers a reconnect loop.

use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, NotifyIpInterfaceChange,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;

const IF_TYPE_OTHER: u16 = 0;
const IF_TYPE_SOFTWARE_LOOPBACK: u16 = 24;
const IF_TYPE_PROP_VIRTUAL: u16 = 53; // Wintun / WireGuard / TAP / VPN virtual adapters
const IF_TYPE_TUNNEL: u16 = 131;

struct WatchState {
    on_change: Box<dyn Fn() + Send + Sync + 'static>,
    last_fired_ms: AtomicU64,
    epoch: Instant,
}

/// Returns `true` if a Windows `NET_LUID.Value` identifies a virtual, tunnel, or loopback adapter
/// that must NOT trigger a VPN reconnect.
#[must_use]
pub const fn is_virtual_or_tunnel_luid(luid_value: u64) -> bool {
    let if_type = ((luid_value >> 48) & 0xFFFF) as u16;
    matches!(
        if_type,
        IF_TYPE_OTHER | IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_PROP_VIRTUAL | IF_TYPE_TUNNEL
    )
}

/// RAII guard for Windows physical network interface change notifications (Wi-Fi / Ethernet / hotspot).
pub struct NetworkChangeWatcher {
    handle: HANDLE,
    state_ptr: usize,
}

impl NetworkChangeWatcher {
    /// Registers an OS callback fired (debounced to at most once every 4 seconds) when physical IP interfaces change.
    #[must_use]
    pub fn start(on_change: impl Fn() + Send + Sync + 'static) -> Option<Self> {
        let state = Arc::new(WatchState {
            on_change: Box::new(on_change),
            last_fired_ms: AtomicU64::new(u64::MAX),
            epoch: Instant::now(),
        });
        let raw_ptr = Arc::into_raw(state);
        let mut handle = HANDLE::default();
        // SAFETY: `raw_ptr` stays alive until `CancelMibChangeNotify2` returns in `Drop`.
        let status = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(ip_interface_cb),
                Some(raw_ptr.cast::<c_void>()),
                false,
                &raw mut handle,
            )
        };
        if status.is_ok() {
            Some(Self {
                handle,
                state_ptr: raw_ptr as usize,
            })
        } else {
            // SAFETY: Registration failed; reclaim Arc immediately.
            unsafe {
                drop(Arc::from_raw(raw_ptr));
            }
            None
        }
    }
}

impl Drop for NetworkChangeWatcher {
    fn drop(&mut self) {
        let cancelled = if self.handle.is_invalid() {
            true
        } else {
            // SAFETY: Cancelling notification waits for in-flight callbacks to finish.
            let ok = unsafe { CancelMibChangeNotify2(self.handle) }.is_ok();
            self.handle = HANDLE::default();
            ok
        };
        if cancelled && self.state_ptr != 0 {
            // SAFETY: Only reclaim `Arc` when `CancelMibChangeNotify2` succeeded so no callback can UAF.
            unsafe {
                drop(Arc::from_raw(self.state_ptr as *const WatchState));
            }
            self.state_ptr = 0;
        }
    }
}

unsafe extern "system" fn ip_interface_cb(
    callercontext: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    _notificationtype: MIB_NOTIFICATION_TYPE,
) {
    if callercontext.is_null() {
        return;
    }
    if !row.is_null() {
        // SAFETY: `row` is provided by Windows IP Helper API for the duration of this callback.
        let luid_val = unsafe { (*row).InterfaceLuid.Value };
        if is_virtual_or_tunnel_luid(luid_val) {
            return;
        }
    }
    // SAFETY: Valid `WatchState` Arc alive until `CancelMibChangeNotify2` completes.
    let state = unsafe { &*(callercontext.cast::<WatchState>()) };
    let now_ms = u64::try_from(state.epoch.elapsed().as_millis()).unwrap_or(0);
    let prev = state.last_fired_ms.load(Ordering::Relaxed);
    let elapsed_ok = prev == u64::MAX || now_ms.saturating_sub(prev) >= 4_000;
    if elapsed_ok
        && state
            .last_fired_ms
            .compare_exchange(prev, now_ms, Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
    {
        (state.on_change)();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_wintun_tunnel_and_loopback_luids() {
        assert!(is_virtual_or_tunnel_luid(
            u64::from(IF_TYPE_PROP_VIRTUAL) << 48
        ));
        assert!(is_virtual_or_tunnel_luid(u64::from(IF_TYPE_TUNNEL) << 48));
        assert!(is_virtual_or_tunnel_luid(
            u64::from(IF_TYPE_SOFTWARE_LOOPBACK) << 48
        ));
        assert!(!is_virtual_or_tunnel_luid(6_u64 << 48)); // Ethernet
        assert!(!is_virtual_or_tunnel_luid(71_u64 << 48)); // Wi-Fi
    }
}
