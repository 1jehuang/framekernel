# Lean <-> Rust link for the side door

Connects the form-lang two-tier kernel theorems (`~/form-lang/FormLang/Tenancy*.lean`)
to `crates/kernel/src/sidedoor.rs`. Gate: `scripts/verify-lean-link.sh` (seconds, laptop-safe).

## Tool choice

* **Aeneas/Charon** (Rust MIR -> Lean): the right tool in principle, but needs a pinned
  nightly plus an OCaml build of Charon and Aeneas on every runner, extracts the whole
  module (traits, `Result`, `SandboxRng`) into a monadic encoding unrelated to form-lang's
  `Prog`/`Cost` calculus, and we would still have to prove that encoding equals the form-lang
  objects. Not installed here; too heavy for the payoff today.
* **Verus** (already pinned in `scripts/verify-verus.sh`): proves Rust in Verus's logic,
  not in Lean, so it does not produce a Lean statement the Tenancy theorems can consume.
  It duplicates Kani rather than linking.
* **Chosen: a strict purpose-built extractor** `scripts/sidedoor-lean-extract.py`. The contract
  core is a tiny first-order subset, so it is translated directly into form-lang's own
  `Iface`/`Prog`/`Cost`. Anything outside the accepted shapes aborts the extraction (fail closed).

## What is generated from Rust (mechanical)

`FormLang/RustSidedoorGen.lean`: `Cost` field order, every `price::*` constant, `R_*` rights,
errnos, `CountingMapper` charge per `Mapper` method (as interface `HalM`), `LinuxOp`,
`linux_price`, `linux_run` (counted `while` loops become `Prog.rep`), `SideCap` fields,
`SideCap::restrict`, `Kernel::check`, `Domain::may_defer`.

## What is mirrored by hand (pinned)

`drain`, `snapshot`, `restore`, `cas_map`, `unmap_deferred`, `on_enter_user`,
`on_tenant_switch`, `add_thread`. Their sources are SHA-256 pinned in
`scripts/sidedoor-lean-pins.txt`. Any edit fails the gate until someone re-reviews the
Lean mirror (`drainCost`, `snapshotCost`, `restoreOk`, `unmapDeferredFlushes`) and reruns
`--write`.

## Lean results (`FormLang/RustLink.lean`, 0 sorry, standard axioms, in `Audit.lean`)

| form-lang theorem | Rust-linked statement | linkage |
|---|---|---|
| `linux_zero_cost` | `linux_run_exact`: extracted `linux_run` costs exactly `linux_price`; `rk_linux_zero_cost` | generated code |
| `cap_tenant_scoped` | `check_sound`, `restrict_sub`, `restrict_tenant`, `rk_cap_tenant_scoped` | generated code |
| `share_public_only` | `rk_share_public_only`: cost `pi + MAP_4K` (zero-copy) | instance only; `Visibility` check not linked |
| `cross_tenant_flush_unskippable` | `rk_cross_tenant_flush_unskippable` (>= 1 flush every op), `shared_always_flushes`, `unaware_always_flushes` | generated `may_defer` + pinned mirror |
| `sidedoor_snapshot_o1` | `snapshotCost_le` (any pending count <= `SNAPSHOT_ROOT + FLUSH`), `rk_snapshot_o1` | pinned mirror |
| `restore_owner_only` | `restoreOk_owner`, `rk_restore_owner_only` | generated `check` + pinned mirror |
| `unaware_linux_only` | `rk_unaware_linux_only`, `linuxRef_cost` (unaware tenant pays `linux_price`) | generated code |
| `quota_bounds_aware` | `rk_quota_bounds_aware` | instance only; `TenantBudget` not mirrored |

Mutants in the gate (FLUSH price zeroed, munmap flush dropped from `linux_price`,
`map_4k` charged wrong, tenant test removed from `check`, `restrict` widened) each
break the drift check and the Lean proofs or extraction.

## Not linked (honest)

* `KParams` instance choices are ours: `pi = FLUSH`, `cShare = MAP_4K` (one page),
  `cSnap = SNAPSHOT_ROOT + FLUSH`, `out = 0`, `install` is identity (the instance models
  cost and ownership, not memory contents).
* u64 overflow is not modelled (Lean `Nat`); Kani covers bounded overflow.
* `Result`/`?` error paths of `linux_run` (alloc failure) are not extracted.
* Hand mirrors are reviewed, not proved equal to Rust; the pin only detects change.
* The Tenancy partition model (`Part`, per-tenant state) is not refined from real
  `Domain`/`Kernel` state; ownership is linked only through `check`.
* Everything inherits the CountingMapper refinement gap listed in `COST_COMPLETENESS.md`.
