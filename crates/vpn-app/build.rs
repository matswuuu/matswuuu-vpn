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

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let configs = manifest.join("../../configs");
    let mut out = String::new();
    embed(&mut out, "XRAY", &configs.join("xray"));
    embed(&mut out, "SINGBOX", &configs.join("sing-box"));
    embed(&mut out, "CONNECTORS", &configs.join("connectors"));
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    std::fs::write(out_dir.join("templates.rs"), out).unwrap();

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let mut config = slint_build::CompilerConfiguration::new();
    // Phones have no access to the build machine's files: bake resources into the binary.
    if matches!(target_os.as_str(), "android" | "ios") {
        config = config.embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    }
    // Native look per platform; `material` on Android, `cupertino` on iOS, `fluent` elsewhere.
    let style = match target_os.as_str() {
        "android" => "material",
        "ios" => "cupertino",
        _ => "fluent",
    };
    if std::env::var_os("SLINT_STYLE").is_none() {
        config = config.with_style(style.into());
    }
    slint_build::compile_with_config("ui/app.slint", config).unwrap();
}
