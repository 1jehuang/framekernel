//! Inductive (unbounded) Kani proof that two SMT siblings never co-run Ring 3
//! code of different tenants, over the production `coresched` step functions.
//!
//! Bounded 2-CPU interleaving (`coresched::kani_gate_plan`) only covers short
//! traces and blew up past ~65 min at useful depths. Here instead:
//!
//! * `prove_coresched_inv_boot`: the boot state satisfies [`inv`].
//! * `prove_coresched_inv_step`: from an *arbitrary* state satisfying [`inv`],
//!   any single atomic step of either sibling (exactly the Rust functions
//!   `percpu::gate_for` / `ring3_exit` run: `gate_begin`, `gate_word_step`
//!   per CAS, `mitigation_policy::switch_actions` at the fence,
//!   `gate_fenced`, `gate_ready`, Ring 3 execution, trap) yields a state
//!   satisfying [`inv`], and [`inv`] implies [`safe`].
//!
//! By induction on trace length every state reachable by any interleaving of
//! any length is safe: no cross-tenant SMT co-run, a CPU in Ring 3 holds its
//! core for its tenant, and every policy-covered predictor/buffer/L1D
//! structure holds only that tenant's residue. Since each step is one CAS (or
//! CPU-local), interleavings are exactly sequences of these steps.
//! Mutants: `scripts/kani-coresched-induct-mutants.sh` (scratch copy).

use crate::coresched::{
    GateCpu, HOLDERS, MAX_TENANT, NO_TENANT, Ph, core_owner, gate_begin, gate_fenced, gate_ready,
    gate_word_step,
};
use crate::mitigation_policy::{SwitchPolicy, switch_actions};

/// Two SMT siblings sharing one core word.
#[derive(Clone, Copy)]
struct S {
    word: u64,
    g: [GateCpu; 2],
    /// Tenant last fenced in on each CPU (`mitigation` state).
    last: [u64; 2],
    /// Residue owner per structure (BTB, fill buffers, L1D) per CPU.
    res: [[u64; 3]; 2],
}

fn covered(p: SwitchPolicy) -> [bool; 3] {
    [p.ibpb, p.verw, p.l1d]
}

fn running(ph: Ph) -> bool {
    matches!(ph, Ph::Ready | Ph::User)
}

/// Inductive invariant.
fn inv(s: &S, p: SwitchPolicy) -> bool {
    let mut n = 0u64;
    for c in 0..2 {
        let g = s.g[c];
        if g.held > MAX_TENANT {
            return false;
        }
        if g.held != NO_TENANT {
            n += 1;
        }
        match g.ph {
            Ph::Kern => {}
            Ph::Rel => {
                if g.want == NO_TENANT {
                    return false;
                }
            }
            Ph::Claim => {
                if g.want == NO_TENANT || g.held != NO_TENANT {
                    return false;
                }
            }
            Ph::Fence | Ph::Ready | Ph::User => {
                if g.want == NO_TENANT || g.held != g.want {
                    return false;
                }
            }
        }
        if running(g.ph) && s.last[c] != g.want {
            return false;
        }
        let cov = covered(p);
        for i in 0..3 {
            if cov[i] && s.res[c][i] != s.last[c] {
                return false;
            }
        }
    }
    if s.word % HOLDERS != n {
        return false;
    }
    if n == 0 {
        return s.word == 0;
    }
    for c in 0..2 {
        if s.g[c].held != NO_TENANT && s.word / HOLDERS != s.g[c].held {
            return false;
        }
    }
    true
}

/// The safety property (what `kani_gate_plan` asserts per step).
fn safe(s: &S, p: SwitchPolicy) -> bool {
    for c in 0..2 {
        let g = s.g[c];
        if !running(g.ph) {
            continue;
        }
        let t = g.want;
        if g.held != t || core_owner(s.word) != t {
            return false;
        }
        let o = s.g[1 - c];
        if matches!(o.ph, Ph::Fence | Ph::Ready | Ph::User) && o.want != t {
            return false;
        }
        let cov = covered(p);
        for i in 0..3 {
            if cov[i] && s.res[c][i] != t {
                return false;
            }
        }
    }
    true
}

/// One atomic step of CPU `c`; `pick` / `want` resolve its nondeterminism.
fn step(s: &mut S, c: usize, p: SwitchPolicy, pick: bool, want: u64) {
    let cur = s.g[c];
    match cur.ph {
        Ph::Kern => {
            if pick {
                // gate_for(want): the scheduler names a real tenant.
                if want == NO_TENANT || want > MAX_TENANT {
                    return;
                }
                s.g[c] = gate_begin(cur.held, want);
            } else {
                // Outermost ring3_exit: release any claim (one CAS).
                let (n, w) = gate_word_step(cur, s.word);
                s.g[c] = n;
                if let Some(w) = w {
                    s.word = w;
                }
            }
        }
        Ph::Rel | Ph::Claim => {
            let (n, w) = gate_word_step(cur, s.word);
            s.g[c] = n;
            if let Some(w) = w {
                s.word = w;
            }
        }
        Ph::Fence => {
            // mitigation::enter_tenant(want).
            let a = switch_actions(s.last[c], cur.want, p);
            let f = [a.ibpb, a.verw, a.l1d];
            for i in 0..3 {
                if f[i] {
                    s.res[c][i] = cur.want;
                }
            }
            s.last[c] = cur.want;
            s.g[c] = gate_fenced(cur);
        }
        Ph::Ready => {
            assert!(gate_ready(cur));
            s.g[c].ph = Ph::User;
        }
        Ph::User => {
            if pick {
                // Ring 3 runs and leaves its residue everywhere.
                s.res[c] = [cur.want; 3];
            } else {
                // Syscall / fault / IRQ / NMI back into the kernel.
                s.g[c].ph = Ph::Kern;
            }
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_ph() -> Ph {
        match kani::any::<u8>() % 6 {
            0 => Ph::Kern,
            1 => Ph::Rel,
            2 => Ph::Claim,
            3 => Ph::Fence,
            4 => Ph::Ready,
            _ => Ph::User,
        }
    }

    fn any_cpu() -> GateCpu {
        GateCpu {
            held: kani::any(),
            want: kani::any(),
            ph: any_ph(),
        }
    }

    fn any_policy() -> SwitchPolicy {
        SwitchPolicy {
            ibpb: kani::any(),
            verw: kani::any(),
            l1d: kani::any(),
        }
    }

    #[kani::proof]
    fn prove_coresched_inv_boot() {
        let p = any_policy();
        let k = GateCpu {
            held: NO_TENANT,
            want: kani::any(),
            ph: Ph::Kern,
        };
        let s = S {
            word: 0,
            g: [k, k],
            last: [NO_TENANT; 2],
            res: [[NO_TENANT; 3]; 2],
        };
        assert!(inv(&s, p));
        assert!(safe(&s, p));
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn prove_coresched_inv_step() {
        let p = any_policy();
        let mut s = S {
            word: kani::any(),
            g: [any_cpu(), any_cpu()],
            last: kani::any(),
            res: kani::any(),
        };
        kani::assume(inv(&s, p));
        assert!(safe(&s, p), "invariant does not imply safety");
        let c: usize = if kani::any() { 1 } else { 0 };
        step(&mut s, c, p, kani::any(), kani::any());
        assert!(inv(&s, p), "step breaks the core-scheduling invariant");
        assert!(safe(&s, p), "cross-tenant SMT co-run or foreign residue");
    }

    /// Liveness of the claim: from ANY invariant state, the outermost
    /// `ring3_exit` step of a CPU (in the kernel, holding a claim) drops it:
    /// the CPU holds nothing, the core word stops counting it, and once
    /// neither sibling holds a claim the core is free for ANY tenant
    /// (`core_claim` succeeds), so an exited tenant can never keep a core
    /// claimed and starve the other tenants.
    #[kani::proof]
    #[kani::unwind(4)]
    fn prove_coresched_exit_releases_claim() {
        let p = any_policy();
        let mut s = S {
            word: kani::any(),
            g: [any_cpu(), any_cpu()],
            last: kani::any(),
            res: kani::any(),
        };
        kani::assume(inv(&s, p));
        let c: usize = if kani::any() { 1 } else { 0 };
        kani::assume(s.g[c].ph == Ph::Kern && s.g[c].held != NO_TENANT);
        let n0 = s.word % HOLDERS;
        step(&mut s, c, p, false, kani::any());
        assert!(s.g[c].held == NO_TENANT, "exit kept the claim");
        assert!(
            s.word % HOLDERS == n0 - 1,
            "core word still counts the exited CPU"
        );
        assert!(inv(&s, p));
        if s.g[1 - c].held == NO_TENANT {
            assert!(s.word == 0, "core not free after the last claim exits");
            let t: u64 = kani::any();
            kani::assume(t != NO_TENANT && t <= MAX_TENANT);
            assert!(
                crate::coresched::core_claim(s.word, t).is_some(),
                "free core refuses a new tenant"
            );
        }
    }
}
