//! Links the FormLang leaf objects (FORM-CODEV G4) when the `form-leaf`
//! feature is on. `form_bulk_copy.o` and `form_frame_zero.o` come from
//! `$RK_FORM_LEAF_DIR` if set (prebuilt), else they are emitted into
//! `OUT_DIR` by running `$RK_FORM_LANG_DIR/scripts/x64-obj.sh` (default
//! `~/form-lang`; the script also runs FormLang's C differential harnesses),
//! else from `<workspace>/target/form-leaf` (prebuilt by that script).
//! When linked, sets `cfg(form_leaf_linked)`; otherwise `hal::form_leaf`
//! runs its verified Rust loops.
use std::path::{Path, PathBuf};
use std::process::Command;

const OBJS: [&str; 2] = ["form_bulk_copy.o", "form_frame_zero.o"];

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
    if !ok {
        println!("cargo:warning=form-leaf: {} failed", script.display());
    }
    ok
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(form_leaf_linked)");
    println!("cargo:rerun-if-env-changed=RK_FORM_LEAF_DIR");
    println!("cargo:rerun-if-env-changed=RK_FORM_LANG_DIR");
    println!("cargo:rerun-if-changed=build.rs");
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
            for src in ["FormLang", "scripts/x64-obj.sh", "lakefile.lean", "lakefile.toml"] {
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
    let objs: Vec<PathBuf> = OBJS.iter().map(|o| dir.join(o)).collect();
    for o in &objs {
        println!("cargo:rerun-if-changed={}", o.display());
        if !o.is_file() {
            println!("cargo:warning=form-leaf: {} missing, using verified Rust loops", o.display());
            return;
        }
    }
    // x86_64-unknown-uefi links PE/COFF with lld-link: convert the ELF
    // relocatables (no relocations, one `.text`) and name the archive
    // `rk_form_leaf.lib`. The leaves keep the SysV ABI (`extern "sysv64"`).
    let uefi = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("uefi");
    let objs: Vec<PathBuf> = if uefi {
        objs.iter()
            .map(|o| {
                let c = out.join(o.file_name().unwrap()).with_extension("obj");
                let ok = Command::new(std::env::var("OBJCOPY").unwrap_or_else(|_| "objcopy".into()))
                    .args(["-O", "pe-x86-64", "-R", ".note.GNU-stack"])
                    .arg(o)
                    .arg(&c)
                    .status()
                    .is_ok_and(|s| s.success());
                assert!(ok, "form-leaf: objcopy to pe-x86-64 failed for {}", o.display());
                c
            })
            .collect()
    } else {
        objs
    };
    let lib = out.join(if uefi { "rk_form_leaf.lib" } else { "librk_form_leaf.a" });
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
