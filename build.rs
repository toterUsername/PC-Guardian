//! Build-Skript: erzeugt das Programmsymbol (ohne Binär-Asset im Repo), die
//! Versionsinfo und bettet das Manifest (requireAdministrator, PerMonitorV2-DPI,
//! SegmentHeap) als Windows-Ressource in die .exe ein.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[path = "src/icon.rs"]
#[allow(dead_code)]
mod icon;

fn rc_path(p: &Path) -> String {
    p.display().to_string().replace('\\', "\\\\")
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/icon.rs");
    println!("cargo:rerun-if-changed=res/app.manifest");

    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR fehlt"));
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR fehlt"));

    // 1) Multi-Size-Icon aus dem Rust-Rasterizer
    let ico = out.join("app.ico");
    fs::write(&ico, icon::build_ico(&[16, 20, 24, 32, 40, 48, 64, 128], &icon::ACTIVE))
        .expect("app.ico konnte nicht geschrieben werden");

    // 2) Versionsnummern aus Cargo.toml
    let version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "1.0.0".into());
    let mut v: Vec<u16> = version
        .split(['.', '-'])
        .map(|p| p.parse().unwrap_or(0))
        .collect();
    v.resize(4, 0);

    // 3) Ressourcen-Skript (bewusst ohne #include, damit rc.exe keine SDK-Pfade braucht)
    let manifest = root.join("res").join("app.manifest");
    let rc = format!(
        r#"1 ICON "{ico}"
1 24 "{manifest}"
1 VERSIONINFO
 FILEVERSION {a},{b},{c},{d}
 PRODUCTVERSION {a},{b},{c},{d}
 FILEFLAGSMASK 0x3fL
 FILEFLAGS 0x0L
 FILEOS 0x40004L
 FILETYPE 0x1L
 FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040704b0"
        BEGIN
            VALUE "CompanyName", "PC Guardian"
            VALUE "FileDescription", "PC Guardian"
            VALUE "FileVersion", "{version}"
            VALUE "InternalName", "PCGuardian"
            VALUE "LegalCopyright", "MIT License"
            VALUE "OriginalFilename", "PCGuardian.exe"
            VALUE "ProductName", "PC Guardian"
            VALUE "ProductVersion", "{version}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x407, 1200
    END
END
"#,
        ico = rc_path(&ico),
        manifest = rc_path(&manifest),
        a = v[0],
        b = v[1],
        c = v[2],
        d = v[3],
        version = version,
    );
    let rc_file = out.join("app.rc");
    fs::write(&rc_file, rc).expect("app.rc konnte nicht geschrieben werden");

    // Nur an die eigentliche Binary binden – die Test-Harness (`cargo test`) soll ohne
    // requireAdministrator-Manifest laufen.
    embed_resource::compile_for(&rc_file, ["PCGuardian"], embed_resource::NONE)
        .manifest_required()
        .expect("Ressourcen-Kompilierung fehlgeschlagen (rc.exe aus dem Windows SDK benoetigt)");
}
