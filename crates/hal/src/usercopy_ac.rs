//! SMAP (RFLAGS.AC) and result discipline of the usercopy wrappers
//! (`uaccess::instruction_copy::{from_user, to_user}`), the fault-recovery
//! stub `return_efault` and the trap-entry `clac` prologue in `trap.rs`.
//!
//! [`WRAPPER`] is the instruction skeleton of both wrappers; host tests
//! below check it against the actual `asm!` text in `uaccess.rs`, that
//! `return_efault` is exactly `mov rax, -EFAULT; ret`, and that every
//! `trap.rs` entry stub clears AC before calling Rust.
//!
//! Verus (root `crates/hal/verus/usercopy_ac.rs`) proves [`run_copy`], an
//! interpreter of [`WRAPPER`] with the trap semantics, for every SMAP mode,
//! completion or #PF at the copy instruction, and any number of interrupts
//! before, during and after the copy:
//! - SMAP forces AC clear at exit even on set entry, otherwise AC is preserved;
//! - every interrupt or fault handler runs with AC clear when SMAP is on, so
//!   handler code cannot touch user memory;
//! - the result is exactly 0 on completion and exactly `-EFAULT` on a
//!   recovered fault, whatever prefix the copy wrote (the caller then wipes a
//!   started `copy_from_user` destination: `discard_on_error`, Kani).
//!
//! Trusted: x86 semantics of `stac`/`clac`, interrupt gates saving RFLAGS and
//! `iretq` restoring it, and that the page-fault handler redirects only via
//! the Verus-proved `pt_core::fault::recovery_target`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Linux `EFAULT`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const EFAULT: i64 = 14;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Insn {
    /// `cmp [SMAP_ACTIVE], 0; je; stac`
    StacIfSmap,
    /// `cld; call site` where the site is `rep movsb; mov eax, 0; ret`.
    CallSite,
    /// `cmp [SMAP_ACTIVE], 0; je; clac`
    ClacIfSmap,
}

/// Instruction `pc` of both wrappers ([`WRAPPER`] in order).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        pc == 0 ==> r == Insn::StacIfSmap,
        pc == 1 ==> r == Insn::CallSite,
        pc >= 2 ==> r == Insn::ClacIfSmap,
))]
pub fn wrapper(pc: usize) -> Insn {
    if pc == 0 {
        Insn::StacIfSmap
    } else if pc == 1 {
        Insn::CallSite
    } else {
        Insn::ClacIfSmap
    }
}

/// Both wrappers, in order (host tests compare this with the `asm!` text).
#[cfg(test)]
pub const WRAPPER: [Insn; 3] = [Insn::StacIfSmap, Insn::CallSite, Insn::ClacIfSmap];

/// Interrupt or exception gate: save RFLAGS, `clac` if SMAP, run the handler,
/// `iretq` (restore). Returns (AC seen by the handler, AC after return).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        smap ==> !r.0,
        !smap ==> r.0 == ac,
        r.1 == ac,
))]
fn gate(smap: bool, ac: bool) -> (bool, bool) {
    let saved = ac;
    let handler_ac = if smap { false } else { ac };
    (handler_ac, saved)
}

/// `n` interrupts at one point. Returns (all handlers saw AC clear, AC).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        smap ==> r.0,
        !ac ==> r.0,
        r.1 == ac,
))]
fn irqs(smap: bool, ac: bool, n: u32) -> (bool, bool) {
    let mut ok = true;
    let mut a = ac;
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant a == ac, i <= n, smap ==> ok, !ac ==> ok,
        decreases n - i,
    ))]
    while i < n {
        let (h, after) = gate(smap, a);
        ok = ok && !h;
        a = after;
        i += 1;
    }
    (ok, a)
}

/// Execute [`WRAPPER`] with AC initially `ac0`. `fault`: the `rep movsb`
/// takes a recoverable #PF (after any prefix); the handler redirects the
/// saved RIP to `return_efault`, `iretq` restores the saved RFLAGS, the stub
/// sets RAX and returns to the wrapper's next instruction.
/// Returns (AC at exit, RAX, every handler ran with AC clear or no user window was open).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.0 == (ac0 && !smap),
        r.1 == if fault { -EFAULT } else { 0 },
        smap ==> r.2,
))]
pub fn run_copy(
    smap: bool,
    ac0: bool,
    fault: bool,
    before: u32,
    during: u32,
    after: u32,
) -> (bool, i64, bool) {
    let mut ac = ac0;
    let mut rax: i64 = 0x5a5a;
    let mut ok = true;
    let mut pc = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            pc <= 3,
            smap ==> ok,
            pc == 0 ==> ac == ac0,
            1 <= pc <= 2 ==> ac == (ac0 || smap),
            pc == 3 ==> ac == (ac0 && !smap),
            pc >= 2 ==> rax == if fault { -EFAULT } else { 0 },
        decreases 3 - pc,
    ))]
    while pc < 3 {
        let (h, a) = irqs(
            smap,
            ac,
            if pc == 0 {
                before
            } else if pc == 1 {
                during
            } else {
                after
            },
        );
        ok = ok && h;
        ac = a;
        match wrapper(pc) {
            Insn::StacIfSmap => {
                if smap {
                    ac = true;
                }
            }
            Insn::CallSite => {
                if fault {
                    let (h, restored) = gate(smap, ac);
                    ok = ok && !h;
                    ac = restored;
                    rax = -EFAULT;
                } else {
                    rax = 0;
                }
            }
            Insn::ClacIfSmap => {
                if smap {
                    ac = false;
                }
            }
        }
        pc += 1;
    }
    (ac, rax, ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Body of the `asm!(` invocation that contains `site = sym <site>`.
    fn wrapper_asm(src: &str, site: &str) -> String {
        let at = src
            .find(&format!("site = sym {site}"))
            .expect("wrapper present");
        let start = src[..at].rfind("asm!(").expect("asm! start");
        src[start..at].to_string()
    }

    fn insns(asm: &str) -> Vec<Insn> {
        let mut out = Vec::new();
        for line in asm.split(['"', ',']) {
            match line.trim() {
                "stac" => out.push(Insn::StacIfSmap),
                "call {site}" => out.push(Insn::CallSite),
                "clac" => out.push(Insn::ClacIfSmap),
                _ => {}
            }
        }
        out
    }

    #[test]
    fn wrapper_asm_matches_verified_skeleton() {
        assert_eq!([wrapper(0), wrapper(1), wrapper(2)], WRAPPER);
        let src = include_str!("uaccess.rs");
        for site in ["from_user_site", "to_user_site"] {
            let asm = wrapper_asm(src, site);
            assert_eq!(insns(&asm), WRAPPER, "{site} wrapper diverges from WRAPPER");
            // Both AC edges are conditional on the same SMAP flag.
            assert_eq!(
                asm.matches("cmp byte ptr [rip + {smap}], 0").count(),
                2,
                "{site}"
            );
        }
    }

    #[test]
    fn return_efault_is_exactly_mov_ret() {
        let src = include_str!("uaccess.rs");
        let at = src.find("fn return_efault()").expect("stub");
        let body = &src[at..at + 200];
        assert!(
            body.contains(r#"naked_asm!("mov rax, {error}", "ret", error = const -super::EFAULT)"#),
            "return_efault changed: {body}"
        );
        assert_eq!(super::EFAULT, crate::paging::pt_core::EFAULT);
    }

    #[test]
    fn every_trap_stub_clears_ac_before_calling_rust() {
        let src = include_str!("trap.rs");
        let mut stubs = 0;
        for (at, _) in src.match_indices("naked_asm!(") {
            let body = &src[at..];
            let end = body.find(");\n").unwrap_or(body.len());
            let body = &body[..end];
            let Some(call) = body.find("\"call {") else {
                continue;
            };
            if !body.contains("smap = sym crate::uaccess::SMAP_ACTIVE") {
                continue;
            }
            stubs += 1;
            let clac = body.find("\"clac\"").expect("SMAP stub without clac");
            assert!(clac < call, "clac after the Rust call");
        }
        assert!(
            stubs >= 6,
            "expected the SMAP-aware entry stubs, found {stubs}"
        );
    }

    #[test]
    fn interpreter_exhaustive_small() {
        for smap in [false, true] {
            for fault in [false, true] {
                for n in 0..3 {
                    for ac0 in [false, true] {
                        let (ac, rax, ok) = run_copy(smap, ac0, fault, n, n, n);
                        assert_eq!(ac, ac0 && !smap);
                        assert_eq!(rax, if fault { -EFAULT } else { 0 });
                        assert_eq!(ok, smap || !ac0 || (n == 0 && !fault));
                    }
                }
            }
        }
    }
}
