//! Links the FormLang leaf object (FORM-CODEV G4) when the `form-leaf`
//! feature is on and the object exists. Object path: `$RK_FORM_LEAF_OBJ`,
//! default `target/form-leaf/rk_form_leaf.o` (emitted by FormLang, M3.2).
//! When linked, sets `cfg(form_leaf_linked)`; otherwise `hal::form_leaf`
//! runs its verified Rust loops.
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(form_leaf_linked)");
    println!("cargo:rerun-if-env-changed=RK_FORM_LEAF_OBJ");
    if std::env::var_os("CARGO_FEATURE_FORM_LEAF").is_none() {
        return;
    }
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let obj = std::env::var_os("RK_FORM_LEAF_OBJ")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../../target/form-leaf/rk_form_leaf.o"));
    println!("cargo:rerun-if-changed={}", obj.display());
    if !obj.is_file() {
        println!(
            "cargo:warning=form-leaf: {} not found, using verified Rust loops",
            obj.display()
        );
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let lib = out.join("librk_form_leaf.a");
    let _ = std::fs::remove_file(&lib);
    let ok = Command::new(std::env::var("AR").unwrap_or_else(|_| "ar".into()))
        .arg("crs")
        .arg(&lib)
        .arg(&obj)
        .status()
        .is_ok_and(|s| s.success());
    assert!(ok, "form-leaf: ar failed to archive {}", obj.display());
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=rk_form_leaf");
    println!("cargo:rustc-cfg=form_leaf_linked");
}
