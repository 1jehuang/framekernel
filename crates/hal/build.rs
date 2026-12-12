//! Links the FormLang leaf objects (FORM-CODEV G4) when the `form-leaf`
//! feature is on. `form_bulk_copy.o` and `form_frame_zero.o` come from
//! `$RK_FORM_LEAF_DIR` if set (prebuilt), else they are emitted into
//! `OUT_DIR` by running `$RK_FORM_LANG_DIR/scripts/x64-obj.sh` (default
//! `~/form-lang`; the script also runs FormLang's C differential harnesses),
//! else from `<workspace>/target/form-leaf` (prebuilt by that script).
//! The x86-64 feature requires a checked pair. A failed generator or
//! differential must not silently select stale objects or the Rust loops.
use std::path::{Path, PathBuf};
use std::process::Command;

// Review new ELF bytes against the FormLang proof and rerun the differentials
// before updating either pin. A matching declaration alone cannot identify code.
const OBJS: [(&str, &str); 2] = [
    (
        "form_bulk_copy.o",
        "364f71564d1d9afb0ef5ad8e2d2f0aec230751ecd9e32f41271dbbf5adde236d",
    ),
    (
        "form_frame_zero.o",
        "765c6acfb9d9265dab37d5b7327b543dcf1080d81338a0649927bfc4790c2388",
    ),
];

fn checked_objects(dir: &Path, out: &Path) -> Vec<PathBuf> {
    let abi = dir.join("form_frame_abi.rs");
    println!("cargo:rerun-if-changed={}", abi.display());
    let bindings = std::fs::read(&abi).unwrap_or_else(|e| {
        panic!(
            "form-leaf: {}: {e}; regenerate with scripts/x64-obj.sh",
            abi.display()
        )
    });
    assert!(
        bindings == include_bytes!("form_frame_abi.rs"),
        "form-leaf: ABI mismatch"
    );
    // Check a private copy so ar/objcopy consume exactly the checked bytes,
    // even when someone regenerates a shared prebuilt directory concurrently.
    let checked = out.join("checked");
    std::fs::create_dir_all(&checked).expect("form-leaf: create checked directory");
    OBJS.iter()
        .map(|&(name, digest)| {
            let src = dir.join(name);
            println!("cargo:rerun-if-changed={}", src.display());
            let dst = checked.join(name);
            std::fs::copy(&src, &dst)
                .unwrap_or_else(|e| panic!("form-leaf: {}: {e}", src.display()));
            let result = Command::new("sha256sum")
                .current_dir(&checked)
                .arg(name)
                .output()
                .expect("form-leaf: run sha256sum");
            assert!(
                result.status.success()
                    && result.stdout == format!("{digest}  {name}\n").as_bytes(),
                "form-leaf: object mismatch: {name}"
            );
            dst
        })
        .collect()
}

fn emit(form_lang: &Path, out: &Path) -> bool {
    let script = form_lang.join("scripts/x64-obj.sh");
    if !script.is_file() {
        println!("cargo:warning=form-leaf: {} not found", script.display());
        return false;
    }
    let mut path = std::env::var_os("PATH").unwrap_or_default();
    if let Some(home) = std::env::var_os("HOME") {
        let mut p = std::env::split_paths(&path).collect::<Vec<_>>();
        p.push(PathBuf::from(home).join(".elan/bin"));
        path = std::env::join_paths(p).unwrap();
    }
    let ok = Command::new("bash")
        .arg(&script)
        .arg(out)
        .current_dir(form_lang)
        .env("PATH", path)
        .status()
        .is_ok_and(|s| s.success());
    assert!(ok, "form-leaf: {} failed", script.display());
    true
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(form_leaf_linked)");
    println!("cargo:rerun-if-env-changed=RK_FORM_LEAF_DIR");
    println!("cargo:rerun-if-env-changed=RK_FORM_LANG_DIR");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=form_frame_abi.rs");
    if std::env::var_os("CARGO_FEATURE_FORM_LEAF").is_none() {
        return;
    }
    // The leaves are x86-64 SysV code.
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("x86_64") {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let dir = match std::env::var_os("RK_FORM_LEAF_DIR") {
        Some(d) => PathBuf::from(d),
        None => {
            let fl = std::env::var_os("RK_FORM_LANG_DIR")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join("form-lang")))
                .unwrap_or_default();
            for src in [
                "FormLang",
                "scripts/x64-obj.sh",
                "scripts/x64",
                "lean-toolchain",
                "lakefile.lean",
                "lakefile.toml",
            ] {
                if !fl.join(src).exists() && src.starts_with("lakefile") {
                    continue;
                }
                println!("cargo:rerun-if-changed={}", fl.join(src).display());
            }
            let d = out.join("form-leaf");
            let _ = std::fs::create_dir_all(&d);
            if emit(&fl, &d) {
                d
            } else {
                // Sandboxed builders (no form-lang checkout): objects that
                // `x64-obj.sh <workspace>/target/form-leaf` emitted earlier.
                let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
                manifest.join("../../target/form-leaf")
            }
        }
    };
    let objs = checked_objects(&dir, &out);
    // x86_64-unknown-uefi links PE/COFF with lld-link: convert the ELF
    // relocatables (no relocations, one `.text`) and name the archive
    // `rk_form_leaf.lib`. The leaves keep the SysV ABI (`extern "sysv64"`).
    let uefi = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("uefi");
    let objs: Vec<PathBuf> = if uefi {
        objs.iter()
            .map(|o| {
                let c = out.join(o.file_name().unwrap()).with_extension("obj");
                let ok =
                    Command::new(std::env::var("OBJCOPY").unwrap_or_else(|_| "objcopy".into()))
                        .args(["-O", "pe-x86-64", "-R", ".note.GNU-stack"])
                        .arg(o)
                        .arg(&c)
                        .status()
                        .is_ok_and(|s| s.success());
                assert!(
                    ok,
                    "form-leaf: objcopy to pe-x86-64 failed for {}",
                    o.display()
                );
                c
            })
            .collect()
    } else {
        objs
    };
    let lib = out.join(if uefi {
        "rk_form_leaf.lib"
    } else {
        "librk_form_leaf.a"
    });
    let _ = std::fs::remove_file(&lib);
    let ok = Command::new(std::env::var("AR").unwrap_or_else(|_| "ar".into()))
        .arg("crs")
        .arg(&lib)
        .args(&objs)
        .status()
        .is_ok_and(|s| s.success());
    assert!(ok, "form-leaf: ar failed");
    if uefi {
        // rustc's UEFI target probes `lib<name>.a`, not only `<name>.lib`.
        std::fs::copy(&lib, out.join("librk_form_leaf.a")).expect("form-leaf: copy archive");
    }
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=rk_form_leaf");
    println!("cargo:rustc-cfg=form_leaf_linked");
}
