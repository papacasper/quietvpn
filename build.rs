//! Builds the window's UI and gives `quietvpn-gui.exe` its icon and manifest.

use std::fmt::Write as _;
use std::path::PathBuf;

#[path = "src/gui/icons.rs"]
#[allow(dead_code)]
mod icons;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=src/gui/icons.rs");
    println!("cargo::rerun-if-changed=assets/gui.manifest");
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/app.slint", config).expect("ui/app.slint");

    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let here = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("manifest dir"));
    std::fs::write(out.join("quietvpn.ico"), icon_file()).expect("icon");
    let quote = |p: PathBuf| p.display().to_string().replace('\\', "/");
    let mut script = String::new();
    let _ = writeln!(script, "1 ICON \"{}\"", quote(out.join("quietvpn.ico")));
    let manifest = here.join("assets").join("gui.manifest");
    let _ = writeln!(script, "1 24 \"{}\"", quote(manifest));
    let resource = out.join("gui.rc");
    std::fs::write(&resource, script).expect("resource script");
    embed_resource::compile_for(&resource, ["quietvpn-gui"], embed_resource::NONE)
        .manifest_required()
        .expect("resources");
    println!("cargo::rustc-link-arg-bin=quietvpn-gui=/MANIFEST:NO");
}

/// A Windows icon file holding the program icon at the usual sizes.
fn icon_file() -> Vec<u8> {
    let sizes = [16u32, 24, 32, 48, 64, 256];
    let images: Vec<Vec<u8>> = sizes.iter().map(|&s| bitmap(s)).collect();
    let mut file = vec![0, 0, 1, 0];
    file.extend((sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (size, image) in sizes.iter().zip(&images) {
        let side = if *size == 256 { 0 } else { *size as u8 };
        file.extend([side, side, 0, 0, 1, 0, 32, 0]);
        file.extend((image.len() as u32).to_le_bytes());
        file.extend(offset.to_le_bytes());
        offset += image.len() as u32;
    }
    images.into_iter().for_each(|i| file.extend(i));
    file
}

/// One icon image: a bitmap header, BGRA rows bottom up, then an empty mask.
fn bitmap(size: u32) -> Vec<u8> {
    let rgba = icons::rgba(icons::Kind::App, size);
    let mut out = Vec::new();
    for value in [40, size, size * 2] {
        out.extend(value.to_le_bytes());
    }
    out.extend([1, 0, 32, 0]);
    out.extend([0u8; 24]);
    for row in rgba.chunks((size * 4) as usize).rev() {
        for p in row.chunks(4) {
            out.extend([p[2], p[1], p[0], p[3]]);
        }
    }
    out.extend(vec![0u8; (size.div_ceil(32) * 4 * size) as usize]);
    out
}
