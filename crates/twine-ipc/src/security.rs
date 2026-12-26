//! Hardened security validation enforced by `twine-svc.exe` before launching any privileged core.
//!
//! Defends against privilege escalation and SSD wear by:
//! 1. Verifying exact SHA-256 hashes of `sing-box.exe` and `xray.exe` while holding a read-only
//!    share lock (`FILE_SHARE_READ`) to eliminate TOCTOU binary swap races.
//! 2. Rejecting case-insensitive duplicate JSON keys (blocking Go `encoding/json` shadowing) and
//!    performing all policy checks case-insensitively with strict allowlists.
//! 3. Rejecting any config that writes to disk (`cache_file`, `log.output`, `log.access`,
//!    `log.error`, `log.dnsLog`, `external_ui`, `acme`, `state_directory`, etc.) or reads
//!    arbitrary/UNC paths as `SYSTEM`.
//! 4. Enforcing strictly loopback (`127.0.0.1:<port >= 1024>`) listeners, non-empty Clash API
//!    secrets, and port consistency with the execution plan.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::net::SocketAddrV4;
use std::path::{Component, Path, Prefix};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::protocol::ServiceStartPlan;

/// Security policy violation detected by `twine-svc.exe`.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Config attempted to enable a forbidden disk-write field.
    #[error("forbidden disk-write setting in config: {0}")]
    ForbiddenDiskWrite(&'static str),

    /// Config attempted to expose a local listener on a non-loopback interface or privileged port.
    #[error("local listener must bind strictly to 127.0.0.1:<port >= 1024> (found '{0}')")]
    NonLoopbackBind(String),

    /// Config contained an unsafe or remote `rule_set`.
    #[error("unsafe rule_set entry: {0}")]
    UnsafeRuleSet(String),

    /// Config violated the service allowlist or structural security invariants.
    #[error("unsafe config field or structure: {0}")]
    UnsafeConfig(String),

    /// Binary SHA-256 did not match the pinned release digest.
    #[error("SHA-256 mismatch for {}: expected {expected}, got {actual}", path.display())]
    Sha256Mismatch {
        /// Path to the checked executable.
        path: std::path::PathBuf,
        /// Expected lowercase hex digest.
        expected: String,
        /// Actual lowercase hex digest.
        actual: String,
    },

    /// I/O error while reading binary for hashing.
    #[error("failed to read binary for SHA-256 verification: {0}")]
    Io(#[from] io::Error),
}

/// Opens `path` with a read-only share lock (`FILE_SHARE_READ` on Windows, denying concurrent
/// write/delete) and verifies its SHA-256 matches `expected_hex`.
///
/// Keeping the returned [`File`] handle alive across `Command::spawn()` closes the TOCTOU window
/// between integrity verification and process creation.
pub fn open_and_verify_sha256(path: &Path, expected_hex: &str) -> Result<File, PolicyError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ (0x1): permits CreateProcessW image mapping while blocking write/delete.
        opts.share_mode(1);
    }

    let mut file = opts.open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = format!("{:x}", hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_hex.trim()) {
        return Err(PolicyError::Sha256Mismatch {
            path: path.to_path_buf(),
            expected: expected_hex.to_ascii_lowercase(),
            actual,
        });
    }
    Ok(file)
}

/// Verifies that the file at `path` matches `expected_hex` (case-insensitive SHA-256).
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<(), PolicyError> {
    open_and_verify_sha256(path, expected_hex).map(|_| ())
}

/// Validates every config inside a [`ServiceStartPlan`] against Twine's service security policy.
pub fn validate_plan_security(plan: &ServiceStartPlan) -> Result<(), PolicyError> {
    match plan {
        ServiceStartPlan::SingBoxOnly {
            singbox_config,
            clash_api,
        } => {
            validate_singbox_config(singbox_config)?;
            verify_clash_api_port(singbox_config, clash_api.port)
        }
        ServiceStartPlan::Tandem {
            singbox_config,
            xray_config,
            tandem_socks,
            clash_api,
        } => {
            validate_singbox_config(singbox_config)?;
            validate_xray_config(xray_config)?;
            verify_clash_api_port(singbox_config, clash_api.port)?;
            verify_xray_inbound_port(xray_config, tandem_socks.port)
        }
        ServiceStartPlan::XrayOnly { xray_config } => validate_xray_config(xray_config),
    }
}

const ALLOWED_SINGBOX_TOP: &[&str] = &[
    "log",
    "dns",
    "inbounds",
    "outbounds",
    "endpoints",
    "route",
    "experimental",
];

const FORBIDDEN_SINGBOX_KEYS: &[&str] = &[
    "cache_file",
    "external_ui",
    "external_ui_download_url",
    "external_ui_download_detour",
    "v2ray_api",
    "certificate_path",
    "key_path",
    "certificate_directory_path",
    "acme",
    "state_directory",
    "config_path",
    "cache_path",
    "data_directory",
];

const ALLOWED_XRAY_TOP: &[&str] = &[
    "log",
    "inbounds",
    "outbounds",
    "routing",
    "dns",
    "burstObservatory",
    "observatory",
];

/// Enforces zero-SSD-wear, case-insensitive allowlist, and privilege-safety rules on a `sing-box` JSON config.
#[allow(clippy::too_many_lines)]
pub fn validate_singbox_config(cfg: &Value) -> Result<(), PolicyError> {
    reject_case_insensitive_duplicates(cfg)?;

    let root = cfg.as_object().ok_or_else(|| {
        PolicyError::UnsafeConfig("sing-box config must be a JSON object".to_owned())
    })?;

    // 1. Strict top-level key allowlist (blocks `services`, `certificate`, `ntp`, etc.).
    for key in root.keys() {
        if !ALLOWED_SINGBOX_TOP
            .iter()
            .any(|&a| key.eq_ignore_ascii_case(a))
        {
            return Err(PolicyError::UnsafeConfig(format!(
                "disallowed top-level sing-box key '{key}'"
            )));
        }
    }

    // 2. Check `experimental` (forbid `cache_file`, `v2ray_api`, `external_ui`, weak/non-loopback `clash_api`).
    if let Some(exp_val) = get_ci(root, "experimental") {
        let exp = exp_val.as_object().ok_or_else(|| {
            PolicyError::UnsafeConfig("experimental must be an object".to_owned())
        })?;
        if get_ci(exp, "cache_file").is_some() {
            return Err(PolicyError::ForbiddenDiskWrite("experimental.cache_file"));
        }
        for key in exp.keys() {
            if !key.eq_ignore_ascii_case("clash_api") {
                return Err(PolicyError::UnsafeConfig(format!(
                    "disallowed experimental key '{key}'"
                )));
            }
        }
        if let Some(clash_val) = get_ci(exp, "clash_api") {
            validate_clash_api(clash_val)?;
        }
    }

    // 3. Forbid `log.output` regardless of JSON value type (prevents arbitrary file write as SYSTEM).
    if let Some(log_val) = get_ci(root, "log") {
        let log = log_val
            .as_object()
            .ok_or_else(|| PolicyError::UnsafeConfig("log must be an object".to_owned()))?;
        if let Some(out) = get_ci(log, "output") {
            let is_benign_empty =
                out.is_null() || out.as_str().is_some_and(|s| s.trim().is_empty());
            if !is_benign_empty {
                return Err(PolicyError::ForbiddenDiskWrite("log.output"));
            }
        }
        for key in log.keys() {
            if !["level", "timestamp", "disabled", "output"]
                .iter()
                .any(|&a| key.eq_ignore_ascii_case(a))
            {
                return Err(PolicyError::UnsafeConfig(format!(
                    "disallowed log key '{key}'"
                )));
            }
        }
    }

    // 4. Recursively forbid disk-write / arbitrary-file-read keys anywhere in the sing-box config.
    reject_forbidden_keys_recursive(cfg, FORBIDDEN_SINGBOX_KEYS)?;

    // 5. Validate `inbounds[]`: allow only `tun` (no `platform.http_proxy`) or loopback `mixed`/`socks`/`http`.
    if let Some(inbounds_val) = get_ci(root, "inbounds") {
        let inbounds = inbounds_val
            .as_array()
            .ok_or_else(|| PolicyError::UnsafeConfig("inbounds must be an array".to_owned()))?;
        for inbound_val in inbounds {
            let inbound = inbound_val.as_object().ok_or_else(|| {
                PolicyError::UnsafeConfig("inbound entry must be an object".to_owned())
            })?;
            let ty = get_ci(inbound, "type")
                .and_then(Value::as_str)
                .unwrap_or("");
            if ty.eq_ignore_ascii_case("tun") {
                if get_ci(inbound, "platform").is_some() {
                    return Err(PolicyError::UnsafeConfig(
                        "tun.platform is forbidden under service policy".to_owned(),
                    ));
                }
                if let Some(iface) = get_ci(inbound, "interface_name").and_then(Value::as_str)
                    && !iface.starts_with("twine-")
                {
                    return Err(PolicyError::UnsafeConfig(format!(
                        "tun interface_name must start with 'twine-' (got '{iface}')"
                    )));
                }
            } else if ["mixed", "socks", "http"]
                .iter()
                .any(|&a| ty.eq_ignore_ascii_case(a))
            {
                let listen = get_ci(inbound, "listen")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if listen != "127.0.0.1" {
                    return Err(PolicyError::NonLoopbackBind(listen.to_owned()));
                }
                let port = get_ci(inbound, "listen_port")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if !(1024..=65535).contains(&port) {
                    return Err(PolicyError::NonLoopbackBind(format!("127.0.0.1:{port}")));
                }
                if get_ci(inbound, "tls").is_some() {
                    return Err(PolicyError::UnsafeConfig(
                        "TLS on local sing-box inbound is forbidden".to_owned(),
                    ));
                }
            } else {
                return Err(PolicyError::UnsafeConfig(format!(
                    "disallowed sing-box inbound type '{ty}'"
                )));
            }
        }
    }

    // 6. Validate `endpoints[]`: allow only `wireguard` without incoming `listen_port`.
    if let Some(endpoints_val) = get_ci(root, "endpoints") {
        let endpoints = endpoints_val
            .as_array()
            .ok_or_else(|| PolicyError::UnsafeConfig("endpoints must be an array".to_owned()))?;
        for ep_val in endpoints {
            let ep = ep_val.as_object().ok_or_else(|| {
                PolicyError::UnsafeConfig("endpoint entry must be an object".to_owned())
            })?;
            let ty = get_ci(ep, "type").and_then(Value::as_str).unwrap_or("");
            if !ty.eq_ignore_ascii_case("wireguard") {
                return Err(PolicyError::UnsafeConfig(format!(
                    "disallowed sing-box endpoint type '{ty}'"
                )));
            }
            if get_ci(ep, "listen_port").is_some() {
                return Err(PolicyError::NonLoopbackBind(
                    "wireguard endpoint listen_port is forbidden".to_owned(),
                ));
            }
        }
    }

    // 7. All `route.rule_set` entries must be `type: "local"` with safe `.srs` path (no UNC/traversal/symlink).
    if let Some(route_val) = get_ci(root, "route")
        && let Some(route) = route_val.as_object()
        && let Some(rule_sets) = get_ci(route, "rule_set").and_then(Value::as_array)
    {
        for rs_val in rule_sets {
            let rs = rs_val.as_object().ok_or_else(|| {
                PolicyError::UnsafeRuleSet("rule_set entry must be an object".to_owned())
            })?;
            let rs_type = get_ci(rs, "type").and_then(Value::as_str).unwrap_or("");
            if !rs_type.eq_ignore_ascii_case("local") {
                return Err(PolicyError::UnsafeRuleSet(format!(
                    "only local rule_set allowed, got '{rs_type}'"
                )));
            }
            let path_str = get_ci(rs, "path").and_then(Value::as_str).unwrap_or("");
            validate_local_ruleset_path(path_str)?;
        }
    }

    Ok(())
}

/// Enforces zero-SSD-wear, case-insensitive allowlist, and loopback-only inbound rules on an `Xray-core` JSON config.
pub fn validate_xray_config(cfg: &Value) -> Result<(), PolicyError> {
    reject_case_insensitive_duplicates(cfg)?;

    let root = cfg
        .as_object()
        .ok_or_else(|| PolicyError::UnsafeConfig("xray config must be a JSON object".to_owned()))?;

    // 1. Strict top-level key allowlist (blocks `api`, `reverse`, `metrics`, `stats`, `policy`, `fakedns`).
    for key in root.keys() {
        if !ALLOWED_XRAY_TOP
            .iter()
            .any(|&a| key.eq_ignore_ascii_case(a))
        {
            return Err(PolicyError::UnsafeConfig(format!(
                "disallowed top-level xray key '{key}'"
            )));
        }
    }

    // 2. Forbid `log.access`, `log.error`, and `log.dnsLog`.
    if let Some(log_val) = get_ci(root, "log") {
        let log = log_val
            .as_object()
            .ok_or_else(|| PolicyError::UnsafeConfig("xray log must be an object".to_owned()))?;
        for (field, label) in [("access", "log.access"), ("error", "log.error")] {
            if let Some(val) = get_ci(log, field) {
                let benign = val.is_null()
                    || val.as_str().is_some_and(|s| {
                        let t = s.trim();
                        t.is_empty() || t.eq_ignore_ascii_case("none")
                    });
                if !benign {
                    return Err(PolicyError::ForbiddenDiskWrite(label));
                }
            }
        }
        if let Some(dns_log) = get_ci(log, "dnsLog")
            && !dns_log.is_null()
            && dns_log.as_bool() != Some(false)
        {
            return Err(PolicyError::ForbiddenDiskWrite("log.dnsLog"));
        }
    }

    // 3. Recursively forbid arbitrary file read keys (`certificateFile`, `keyFile`) anywhere in Xray config.
    reject_forbidden_keys_recursive(cfg, &["certificateFile", "keyFile"])?;

    // 4. Validate `inbounds[]`: strictly loopback `127.0.0.1`, integer port >= 1024, `socks`/`http` only.
    if let Some(inbounds_val) = get_ci(root, "inbounds") {
        let inbounds = inbounds_val.as_array().ok_or_else(|| {
            PolicyError::UnsafeConfig("xray inbounds must be an array".to_owned())
        })?;
        for inbound_val in inbounds {
            let inbound = inbound_val.as_object().ok_or_else(|| {
                PolicyError::UnsafeConfig("xray inbound entry must be an object".to_owned())
            })?;
            let listen = get_ci(inbound, "listen")
                .and_then(Value::as_str)
                .unwrap_or("");
            if listen != "127.0.0.1" {
                return Err(PolicyError::NonLoopbackBind(listen.to_owned()));
            }
            let port = get_ci(inbound, "port").and_then(Value::as_u64).unwrap_or(0);
            if !(1024..=65535).contains(&port) {
                return Err(PolicyError::NonLoopbackBind(format!("127.0.0.1:{port}")));
            }
            let proto = get_ci(inbound, "protocol")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !["socks", "http"]
                .iter()
                .any(|&a| proto.eq_ignore_ascii_case(a))
            {
                return Err(PolicyError::UnsafeConfig(format!(
                    "disallowed xray inbound protocol '{proto}'"
                )));
            }
        }
    }

    // 5. Reject `ext:` external geo-file routing rules (prevents UNC path Net-NTLM leak as SYSTEM).
    if let Some(routing_val) = get_ci(root, "routing")
        && let Some(routing) = routing_val.as_object()
        && let Some(rules) = get_ci(routing, "rules").and_then(Value::as_array)
    {
        for rule in rules {
            if let Some(obj) = rule.as_object() {
                for field in ["domain", "ip"] {
                    if let Some(arr) = get_ci(obj, field).and_then(Value::as_array) {
                        for item in arr {
                            if let Some(s) = item.as_str()
                                && s.len() >= 4
                                && s[..4].eq_ignore_ascii_case("ext:")
                            {
                                return Err(PolicyError::UnsafeRuleSet(format!(
                                    "external xray geo rule 'ext:' is forbidden: '{s}'"
                                )));
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn validate_clash_api(clash_val: &Value) -> Result<(), PolicyError> {
    let clash = clash_val
        .as_object()
        .ok_or_else(|| PolicyError::UnsafeConfig("clash_api must be an object".to_owned()))?;

    if get_ci(clash, "external_ui").is_some() {
        return Err(PolicyError::ForbiddenDiskWrite("clash_api.external_ui"));
    }
    if get_ci(clash, "external_ui_download_url").is_some()
        || get_ci(clash, "external_ui_download_detour").is_some()
    {
        return Err(PolicyError::ForbiddenDiskWrite(
            "clash_api.external_ui_download_url",
        ));
    }

    if let Some(controller) = get_ci(clash, "external_controller").and_then(Value::as_str) {
        let parsed = controller.parse::<SocketAddrV4>();
        if !parsed.is_ok_and(|addr| addr.ip().is_loopback() && addr.port() >= 1024) {
            return Err(PolicyError::NonLoopbackBind(controller.to_owned()));
        }
    } else {
        return Err(PolicyError::NonLoopbackBind(
            "missing clash_api.external_controller".to_owned(),
        ));
    }

    let secret = get_ci(clash, "secret")
        .and_then(Value::as_str)
        .unwrap_or("");
    if secret.len() < 16 {
        return Err(PolicyError::UnsafeConfig(
            "clash_api.secret must be at least 16 characters".to_owned(),
        ));
    }

    if let Some(origins) = get_ci(clash, "access_control_allow_origin").and_then(Value::as_array) {
        for origin in origins {
            if origin.as_str().is_some_and(|s| s.trim() == "*") {
                return Err(PolicyError::UnsafeConfig(
                    "clash_api wildcard CORS ('*') is forbidden".to_owned(),
                ));
            }
        }
    }

    Ok(())
}

fn validate_local_ruleset_path(path_str: &str) -> Result<(), PolicyError> {
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        return Err(PolicyError::UnsafeRuleSet("empty rule_set path".to_owned()));
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(PolicyError::UnsafeRuleSet(
            "UNC/device paths are forbidden in rule_set path".to_owned(),
        ));
    }

    let path = Path::new(trimmed);
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err(PolicyError::UnsafeRuleSet(
                    "parent directory traversal ('..') forbidden in rule_set path".to_owned(),
                ));
            }
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(_) => {}
                _ => {
                    return Err(PolicyError::UnsafeRuleSet(
                        "UNC/device prefix forbidden in rule_set path".to_owned(),
                    ));
                }
            },
            _ => {}
        }
    }

    // Reject NTFS Alternate Data Streams (any ':' after an optional drive prefix like "C:").
    let after_drive = if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        &trimmed[2..]
    } else {
        trimmed
    };
    if after_drive.contains(':') {
        return Err(PolicyError::UnsafeRuleSet(
            "NTFS alternate data stream forbidden in rule_set path".to_owned(),
        ));
    }

    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("srs"))
    {
        return Err(PolicyError::UnsafeRuleSet(format!(
            "rule_set path must end with .srs: '{path_str}'"
        )));
    }

    // If present on disk, reject symlinks/junctions to prevent arbitrary file read redirection.
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(PolicyError::UnsafeRuleSet(format!(
            "symlink forbidden in rule_set path: '{path_str}'"
        )));
    }

    Ok(())
}

fn verify_clash_api_port(singbox_config: &Value, expected_port: u16) -> Result<(), PolicyError> {
    let Some(root) = singbox_config.as_object() else {
        return Ok(());
    };
    if let Some(ctrl) = get_ci(root, "experimental")
        .and_then(Value::as_object)
        .and_then(|e| get_ci(e, "clash_api"))
        .and_then(Value::as_object)
        .and_then(|c| get_ci(c, "external_controller"))
        .and_then(Value::as_str)
        && let Ok(addr) = ctrl.parse::<SocketAddrV4>()
        && addr.port() != expected_port
    {
        return Err(PolicyError::UnsafeConfig(format!(
            "clash_api port mismatch: config has {}, plan has {expected_port}",
            addr.port()
        )));
    }
    Ok(())
}

fn verify_xray_inbound_port(xray_config: &Value, expected_port: u16) -> Result<(), PolicyError> {
    let Some(root) = xray_config.as_object() else {
        return Ok(());
    };
    if let Some(inbounds) = get_ci(root, "inbounds").and_then(Value::as_array) {
        let matched = inbounds
            .iter()
            .filter_map(Value::as_object)
            .filter_map(|ib| get_ci(ib, "port").and_then(Value::as_u64))
            .any(|p| p == u64::from(expected_port));
        if !inbounds.is_empty() && !matched {
            return Err(PolicyError::UnsafeConfig(format!(
                "xray tandem port mismatch: expected port {expected_port} not found in inbounds"
            )));
        }
    }
    Ok(())
}

fn get_ci<'a>(map: &'a Map<String, Value>, target: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v)
}

fn reject_case_insensitive_duplicates(val: &Value) -> Result<(), PolicyError> {
    match val {
        Value::Object(map) => {
            let mut seen = HashSet::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if !seen.insert(lower) {
                    return Err(PolicyError::UnsafeConfig(format!(
                        "duplicate case-insensitive JSON key '{k}'"
                    )));
                }
                reject_case_insensitive_duplicates(v)?;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                reject_case_insensitive_duplicates(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn reject_forbidden_keys_recursive(
    val: &Value,
    forbidden: &[&'static str],
) -> Result<(), PolicyError> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                for &bad in forbidden {
                    if k.eq_ignore_ascii_case(bad) {
                        return Err(PolicyError::ForbiddenDiskWrite(bad));
                    }
                }
                reject_forbidden_keys_recursive(v, forbidden)?;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                reject_forbidden_keys_recursive(item, forbidden)?;
            }
        }
        _ => {}
    }
    Ok(())
}
