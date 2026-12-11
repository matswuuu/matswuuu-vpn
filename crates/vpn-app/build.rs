use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Embeds every example under `configs/<dir>` as `(file name, contents)` pairs, so the app
/// offers the same starting points as the CLI docs.
fn embed(out: &mut String, constant: &str, dir: &Path) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    writeln!(out, "pub const {constant}: &[(&str, &str)] = &[").unwrap();
    for file in files {
        println!("cargo:rerun-if-changed={}", file.display());
        let name = file.file_name().unwrap().to_string_lossy();
        let path = file.canonicalize().unwrap();
        writeln!(
            out,
            "    ({name:?}, include_str!({:?})),",
            path.display().to_string()
        )
        .unwrap();
    }
    writeln!(out, "];").unwrap();
}

/// Desktop builds bundle the xray, sing-box and amneziawg cores as Tauri sidecars
/// (`externalBin` in `tauri.{linux,macos,windows}.conf.json`), fetched (amneziawg: built with
/// Go) by `scripts/fetch-cores.sh`. Without them,
/// debug builds (and release builds with `MATSWUUU_VPN_NO_CORES=1`) get empty placeholders, so
/// they still build: connecting then uses the cores in `PATH` (debug) or says they're missing.
fn sidecars(manifest: &Path) {
    println!("cargo:rerun-if-env-changed=MATSWUUU_VPN_NO_CORES");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    if os == "android" || os == "ios" {
        return;
    }
    let target = std::env::var("TARGET").unwrap();
    let exe = if os == "windows" { ".exe" } else { "" };
    let release = std::env::var("PROFILE").as_deref() == Ok("release")
        && std::env::var_os("MATSWUUU_VPN_NO_CORES").is_none();
    for core in ["xray", "sing-box", "amneziawg"] {
        let path = manifest
            .join("binaries")
            .join(format!("matswuuu-vpn-{core}-{target}{exe}"));
        println!("cargo:rerun-if-changed={}", path.display());
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > 0) {
            continue;
        }
        if release {
            panic!(
                "{} is missing: run scripts/fetch-cores.sh --target {target} first (or set \
                 MATSWUUU_VPN_NO_CORES=1 to build without the cores)",
                path.display()
            );
        }
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"").unwrap();
        println!(
            "cargo:warning=no {core} core bundled (scripts/fetch-cores.sh fetches it); connecting \
             uses the one in PATH"
        );
    }
}

/// Windows: an 8 MiB main-thread stack, as on Linux, in place of the 1 MiB default. Tauri runs
/// the IPC handler on the main thread and moves each async command's future through tokio's
/// spawn there; in the MSVC release build those frames add up to more than 1 MiB, so logging in
/// overflowed the stack (STATUS_STACK_OVERFLOW, 0xc00000fd) and the app vanished.
fn stack_size() {
    const STACK: u32 = 8 * 1024 * 1024;
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/STACK:{STACK}");
    } else {
        println!("cargo:rustc-link-arg-bins=-Wl,--stack,{STACK}");
    }
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    sidecars(&manifest);
    stack_size();
    let configs = manifest.join("../../configs");
    let mut out = String::new();
    embed(&mut out, "XRAY", &configs.join("xray"));
    embed(&mut out, "SINGBOX", &configs.join("sing-box"));
    embed(&mut out, "AMNEZIAWG", &configs.join("amneziawg"));
    embed(&mut out, "CONNECTORS", &configs.join("connectors"));
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    std::fs::write(out_dir.join("templates.rs"), out).unwrap();

    tauri_build::build();
}
