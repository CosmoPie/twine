//! Application data directory and core binary path resolution on Windows 11.

use std::path::PathBuf;

use crate::error::WinError;

/// Returns `%LOCALAPPDATA%\Twine` (or `.twine` fallback if `LOCALAPPDATA` is unset).
#[must_use]
pub fn app_data_dir() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
        && !local_app_data.trim().is_empty()
    {
        return PathBuf::from(local_app_data).join("Twine");
    }
    PathBuf::from(".twine")
}

/// Returns the user's `Documents` folder (`%USERPROFILE%\Documents`), falling back to `app_data_dir()`.
#[must_use]
pub fn documents_dir() -> PathBuf {
    if let Ok(profile) = std::env::var("USERPROFILE")
        && !profile.trim().is_empty()
    {
        let docs = PathBuf::from(profile).join("Documents");
        if docs.is_dir() {
            return docs;
        }
    }
    app_data_dir()
}

/// Locates the directory containing `sing-box.exe` (and `xray.exe`).
///
/// Search order:
/// 1. `TWINE_CORES_DIR` environment variable (if set)
/// 2. `<exe_dir>/cores`
/// 3. `<exe_dir>/vendor/cores`
/// 4. `<cwd>/vendor/cores`
/// 5. Ancestor `vendor/cores` relative to `<exe_dir>` (handles `target/debug/twine.exe`)
pub fn find_cores_dir() -> Result<PathBuf, WinError> {
    let mut candidates = Vec::new();

    if let Ok(env_dir) = std::env::var("TWINE_CORES_DIR")
        && !env_dir.trim().is_empty()
    {
        candidates.push(PathBuf::from(env_dir));
    }

    if let Ok(exe_path) = std::env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
    {
        candidates.push(exe_dir.join("cores"));
        candidates.push(exe_dir.join("vendor").join("cores"));
        for ancestor in exe_dir.ancestors().skip(1).take(4) {
            candidates.push(ancestor.join("vendor").join("cores"));
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("vendor").join("cores"));
        candidates.push(cwd.join("cores"));
    }

    for candidate in candidates {
        if candidate.join("sing-box.exe").is_file() {
            return Ok(candidate);
        }
    }

    Err(WinError::CoresDirNotFound)
}
