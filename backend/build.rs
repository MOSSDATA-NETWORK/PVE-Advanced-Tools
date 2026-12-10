//! Builds the web UI (backend/static, written by `npm run build` in frontend/) into the binary,
//! so a release binary carries its own UI and an in-app update replaces both together.
//! Without backend/static the table is empty and the server falls back to STATIC_DIR on disk.
//!
//! QoS agent embedding is opt-in. Set `PVE_QOS_AGENT_ARTIFACT` to a Linux x86-64
//! `pve-native-qos` built before this script runs. This script never invokes Cargo.
//! A path inside `target/` is not watched, so the panel build cannot rebuild itself.
//! With the variable unset, `cargo build --bins` stays a normal build and the panel
//! uses the sibling `pve-native-qos` next to its own executable.
use std::{
    env, fs,
    path::{Path, PathBuf},
};

fn main() {
    // a directory here is scanned recursively; while it is missing the script reruns on every build
    println!("cargo:rerun-if-changed=static");
    let root = Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap()).join("static");
    let mut files = Vec::new();
    if root.is_dir() {
        collect(&root, &root, &mut files);
    }
    files.sort();
    let mut out = String::from("pub static FILES: &[(&str, &[u8])] = &[\n");
    for rel in &files {
        let abs = root.join(rel);
        let abs = abs.to_str().expect("web UI path is not UTF-8");
        out.push_str(&format!("    ({:?}, include_bytes!({:?})),\n", rel, abs));
    }
    out.push_str("];\n");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out_dir.join("web_ui.rs"), out).unwrap();
    embed_agent(&out_dir);
}

/// Copy a trusted QoS agent into OUT_DIR only when the compile-time path is set.
fn embed_agent(out_dir: &Path) {
    println!("cargo:rerun-if-env-changed=PVE_QOS_AGENT_ARTIFACT");
    let generated = out_dir.join("qos_agent.rs");
    let bundled = out_dir.join("pve-native-qos-bundled.bin");
    let configured = env::var("PVE_QOS_AGENT_ARTIFACT")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let Some(raw) = configured else {
        write_if_changed(&generated, "pub const BUNDLED: Option<&[u8]> = None;\n");
        let _ = fs::remove_file(&bundled);
        return;
    };
    let path = PathBuf::from(&raw);
    let path = if path.is_absolute() {
        path
    } else {
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join(path)
    };
    let text = path.to_string_lossy();
    if !text.contains("/target/") {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let meta = fs::symlink_metadata(&path).unwrap_or_else(|err| {
        panic!("QoS agent artifact {}: {err}", path.display());
    });
    if !meta.is_file() {
        panic!("QoS agent artifact is not a regular file");
    }
    if meta.len() < 64 || meta.len() > 128 * 1024 * 1024 {
        panic!("QoS agent artifact size is unsuitable");
    }
    let bytes = fs::read(&path).unwrap_or_else(|err| {
        panic!("QoS agent artifact {}: {err}", path.display());
    });
    let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if bytes.get(..4) != Some(b"\x7fELF") || bytes[4] != 2 || bytes[5] != 1 || machine != 62 {
        panic!("QoS agent artifact is not a Linux x86-64 executable");
    }
    if fs::read(&bundled).ok().as_deref() != Some(bytes.as_slice()) {
        fs::write(&bundled, &bytes).unwrap_or_else(|err| {
            panic!("QoS agent artifact copy failed: {err}");
        });
    }
    let include = bundled.to_str().expect("QoS agent artifact path is not UTF-8");
    write_if_changed(
        &generated,
        &format!("pub const BUNDLED: Option<&[u8]> = Some(include_bytes!({include:?}));\n"),
    );
}

fn write_if_changed(path: &Path, contents: &str) {
    if fs::read_to_string(path).ok().as_deref() == Some(contents) {
        return;
    }
    fs::write(path, contents).unwrap_or_else(|err| panic!("write {}: {err}", path.display()));
}

/// Regular files only: symlinks are skipped so nothing outside static/ can be built in.
fn collect(root: &Path, dir: &Path, files: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("read web UI directory") {
        let path = entry.expect("read web UI entry").path();
        let meta = fs::symlink_metadata(&path).expect("stat web UI entry");
        if meta.is_dir() {
            collect(root, &path, files);
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).unwrap();
            files.push(rel.to_str().expect("web UI file name is not UTF-8").replace('\\', "/"));
        }
    }
}
