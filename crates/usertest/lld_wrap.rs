//! Guest linker shim for Cargo builds that mix executables and proc-macros.
//!
//! The offline Cargo config passes PIE executable link args (`-pie`, `Scrt1.o`)
//! globally because the guest has no C compiler driver. Proc-macro and other
//! `-shared` links must not get them, so drop both for shared links and exec
//! `/bin/ld.lld` with everything else unchanged.
use std::os::unix::process::CommandExt;
use std::process::Command;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let shared = args.iter().any(|a| a == "-shared");
    let filtered = args
        .into_iter()
        .filter(|a| !(shared && (a == "-pie" || a.ends_with("/Scrt1.o"))));
    let err = Command::new("/bin/ld.lld").args(filtered).arg("--threads=1").exec();
    eprintln!("lld-wrap: exec /bin/ld.lld failed: {err}");
    std::process::exit(127);
}
