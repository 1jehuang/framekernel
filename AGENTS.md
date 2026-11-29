# Agent Instructions for rust-kernel

## Mission

`rust-kernel` is a **multi-tenant, snapshot-native, Linux-ABI sandbox OS** written in Rust using a **framekernel** architecture.

Its target workloads are:
1. **Jcode Serverless execution environments** (ephemeral agent workspaces, `jcode server exec-worker`, `bash`, `git`, `rg`, `python`, `node`, stdio MCPs, shell hooks) requiring O(1) CoW workspace snapshots and millisecond freeze/thaw.
2. **`justrust-cloud` multi-tenant build hosts** (`jr-rustc`, `jr-cargo`, `wild`/`mold`, `cargo test`) requiring instant elastic CPU/RAM bursting without VM ballooning and a single shared read-only CAS page cache across tenants.

Read `docs/ARCHITECTURE.md` before designing or modifying any subsystem.

---

## Architectural Invariants (Non-Negotiable)

1. **Strict Framekernel Safety Boundary**
   - `crates/kernel` (and all higher OS subsystem crates) MUST retain `#![forbid(unsafe_code)]`.
   - All `unsafe` code (inline assembly, port I/O, MMIO, DMA, page tables, traps, context switching, usercopy) belongs strictly inside `crates/hal` (or `crates/boot-uefi`).
   - Every `unsafe` block in `crates/hal` MUST have a `// SAFETY:` comment explaining why the invariants hold.
   - Never weaken `#![forbid(unsafe_code)]` in `crates/kernel` to work around a missing HAL primitive. Instead, design a minimal, sound, safe abstraction in `crates/hal`.

2. **Zero-Cost HAL Design**
   - Hot-path HAL interfaces MUST use compile-time static dispatch (`#[cfg(target_arch = ...)]`, generics, `#[inline]`) rather than `dyn Trait` indirect calls.
   - Expose real hardware capabilities (range page mappings, 2 MiB huge pages, batched TLB flushes, zero-copy physical frame handles) rather than lowest-common-denominator single-page or copying APIs.

3. **Scoped Linux x86_64 ABI Contract**
   - Match Linux x86_64 syscall numbers, struct layouts, and `errno` values exactly. Do not invent custom non-Linux syscall semantics for POSIX/Linux operations.
   - Stay strictly within the server/CLI Linux ABI scope. Do not spend effort on desktop hardware drivers (GPUs, audio, Wi-Fi, Bluetooth, USB HID).
   - Never panic the kernel on bad userspace input. Invalid user pointers, malformed ELF binaries, bad FDs, or OOM conditions in userspace MUST return the appropriate Linux `errno` (e.g., `EFAULT`, `EINVAL`, `EBADF`, `ENOMEM`, `ENOEXEC`) or deliver the appropriate signal (`SIGSEGV`, `SIGILL`).

4. **Multi-Tenant Security Invariants**
   - Never trust user pointers: every userspace read/write MUST go through `hal::uaccess` with canonical user-range checks and page-fault recovery.
   - Enforce per-tenant memory, PID, FD, and disk-delta quotas directly at allocation/creation time.
   - Preserve address-space isolation and core-scheduling (no cross-tenant SMT) invariants as SMP is introduced.
   - Keep model credentials and control-plane secrets out of tenant address spaces and VFS mounts.

5. **Snapshot-Native & Elastic Sharing by Construction**
   - Design VFS state around immutable content-addressed layers + CoW overlays so snapshots, forks, and rollbacks remain O(1).
   - Keep sandbox state (VMAs, dirty pages, registers, FDs, VFS overlay) cleanly serializable for freeze/thaw.
   - Maintain a single unified physical frame allocator and shared read-only page cache across tenants.

---

## Build, Test, and Verification Loop

This repo relies on a **closed, automated feedback loop** in QEMU (and host unit tests):

- **Boot & integration test (QEMU + OVMF)**:
  ```sh
  ./scripts/run-qemu.sh
  ```
  - Builds `boot-uefi` for `x86_64-unknown-uefi` using `rustup run stable cargo` (because `x86_64-unknown-uefi` is a cross target unsupported on `justrust` hosted) and boots in QEMU with OVMF and `isa-debug-exit`.
  - Exit code `0x10` via `hal::exit_qemu(0x10)` signals pass (QEMU exit status 33, mapped to 0 by `run-qemu.sh`). Any panic or `hal::exit_qemu(0x11)` fails non-zero.
- **Host unit tests** (for pure `no_std`-compatible logic crates/modules that can also compile on `x86_64-unknown-linux-gnu`):
  - Use `justrust test` (and `justrust check` / `justrust clippy`) for host-targeted crates.
- **Formatting**:
  - Run `cargo fmt` before committing. Keep builds warning-free.

### Milestone Discipline
- Every milestone or subsystem change MUST add or extend an automated test (QEMU boot test, embedded Linux binary test, or host unit test) proving the behavior end-to-end.
- Keep `docs/ARCHITECTURE.md` and `README.md` milestone checkboxes up to date when a milestone lands.

---

## Git Workflow

- Work directly on `main`. Do not create branches or git worktrees unless explicitly requested by the user.
- Commit and push small, working, verified increments as you go.
- Use the user's configured Git identity (Jeremy Huang). Never override `user.name` or `user.email`.
