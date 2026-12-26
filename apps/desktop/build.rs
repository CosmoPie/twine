use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/twine.ico");
    println!("cargo:rerun-if-changed=assets/twine.rc");
    println!("cargo:rerun-if-changed=assets/twine-icon-256.png");

    slint_build::compile("ui/app.slint").expect("failed to compile Slint UI");

    #[cfg(target_os = "windows")]
    {
        // Give the main UI thread an 8 MB stack so Slint's generated debug component tree
        // never overflows Windows' default 1 MB stack on startup.
        println!("cargo:rustc-link-arg-bins=/STACK:8388608");
        embed_windows_icon();
    }
}

#[cfg(target_os = "windows")]
fn embed_windows_icon() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let rc_file = manifest_dir.join("assets").join("twine.rc");
    if !rc_file.is_file() {
        return;
    }

    let Some(rc_exe) = find_windows_rc_exe() else {
        println!("cargo:warning=rc.exe not found; skipping twine.exe icon resource embedding");
        return;
    };

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let res_file = out_dir.join("twine.res");

    let status = Command::new(&rc_exe)
        .args(["/nologo", "/fo"])
        .arg(&res_file)
        .arg(&rc_file)
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg-bins={}", res_file.display());
        }
        Ok(s) => {
            println!("cargo:warning=rc.exe exited with {s}; twine.exe icon not embedded");
        }
        Err(err) => {
            println!("cargo:warning=failed to run rc.exe ({err}); twine.exe icon not embedded");
        }
    }
}

#[cfg(target_os = "windows")]
fn find_windows_rc_exe() -> Option<PathBuf> {
    if let Ok(path) = Command::new("where").arg("rc.exe").output()
        && path.status.success()
        && let Some(first) = String::from_utf8_lossy(&path.stdout).lines().next()
    {
        let p = PathBuf::from(first.trim());
        if p.is_file() {
            return Some(p);
        }
    }

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = std::fs::read_dir(kits_bin).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path().join("x64").join("rc.exe"))
        .filter(|p| p.is_file())
        .collect();
    versions.sort();
    versions.pop()
}
