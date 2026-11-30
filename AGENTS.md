# Agent Instructions for rust-kernel

## Mission

`rust-kernel` is a **bare-metal, multi-tenant, snapshot-native, Linux-ABI cloud OS** written in Rust using a **framekernel** architecture backed by **formal verification**. It targets and is verified on **AWS bare-metal x86_64 hosts** (Nitro `.metal` instances such as `c8a.metal-24xl` / `c8i.metal`: UEFI boot, ACPI/SMP, IOMMU, NVMe, AWS ENA NIC, serial console; no nested microVMs, no `virtio-balloon`, no `virtio-pmem`).

Its first two target workloads are:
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

3. **Scoped Linux x86_64 ABI Contract & Performance**
   - Match Linux x86_64 syscall numbers, struct layouts, and `errno` values exactly. Do not invent custom non-Linux syscall semantics for POSIX/Linux operations.
   - Prioritize fast syscalls and VFS/page-cache hot paths (`rustc`/`cargo`/linkers are extremely syscall- and metadata-heavy; avoid gVisor-style syscall overhead).
   - Support the concrete Linux interfaces required by `justrust` and Jcode: mount + user namespaces (`bwrap`-style canonical workspace mounting), `procfs`, and `cgroup v2` (`cpu.stat`, `cpu.weight`, `cgroup.procs`, `cgroup.threads`) for continuous active-CPU accounting.
   - Stay strictly within the server/CLI Linux ABI scope. Do not spend effort on desktop hardware drivers (consumer GPUs, audio, Wi-Fi, Bluetooth, USB HID).
   - Never panic the kernel on bad userspace input. Invalid user pointers, malformed ELF binaries, bad FDs, or OOM conditions in userspace MUST return the appropriate Linux `errno` (e.g., `EFAULT`, `EINVAL`, `EBADF`, `ENOMEM`, `ENOEXEC`) or deliver the appropriate signal (`SIGSEGV`, `SIGILL`).

4. **Multi-Tenant Security, Formal Verification & Snapshot Correctness Invariants**
   - Never trust user pointers: every userspace read/write MUST go through `hal::uaccess` with canonical user-range checks and page-fault recovery.
   - Enforce per-tenant memory, PID, FD, and disk-delta quotas directly at allocation/creation time.
   - Preserve address-space isolation (KPTI/PCID), core-scheduling (no cross-tenant SMT), `IBPB`/`VERW` barriers, and IOMMU DMA isolation invariants on bare metal.
   - Pair critical `crates/hal` primitives (paging, frame allocator, `uaccess`) and multi-tenant isolation invariants (VFS root containment, quota enforcement, core scheduling, fork RNG re-seeding) with formal verification proofs (Kani / Verus).
   - Snapshot freeze/thaw/fork MUST resync clocks cleanly without drift and **always re-seed the kernel CSPRNG on fork** before returning to userspace.
   - Keep model credentials and control-plane secrets out of tenant address spaces and VFS mounts.

5. **Snapshot-Native & Elastic Sharing by Construction**
   - Design VFS state around immutable content-addressed layers + CoW overlays so snapshots, forks, and rollbacks remain O(1).
   - Maintain a single unified physical frame allocator and shared read-only CAS page cache across all tenants so idle tenants hold ~0 execution RAM and active builds burst instantaneously.
   - Maintain continuous, accurate active-CPU vs. idle-wait accounting for serverless billing and scheduling.
   - Aim for ~100 ms cold boot and minimal resident kernel memory footprint.

---

## Build, Test, and Verification Loop

This repo relies on a **three-tier closed feedback loop** culminating in real **AWS bare-metal verification**:

- **1. Local Boot & Integration Loop (QEMU + OVMF)**:
  ```sh
  ./scripts/run-qemu.sh
  ```
  - Builds `boot-uefi` for `x86_64-unknown-uefi` using `rustup run stable cargo` (because `x86_64-unknown-uefi` is a cross target unsupported on `justrust` hosted) and boots in QEMU with OVMF, COM1 serial, and `isa-debug-exit` (matching AWS Nitro UEFI + NVMe hardware models as closely as possible).
  - Exit code `0x10` via `hal::exit_qemu(0x10)` signals pass (QEMU exit status 33, mapped to 0 by `run-qemu.sh`). Any panic or `hal::exit_qemu(0x11)` fails non-zero.
- **2. Host Unit Tests & Formal Verification**:
  - Use `justrust test` (and `justrust check` / `justrust clippy`) for pure `no_std`-compatible logic crates/modules compiled on `x86_64-unknown-linux-gnu`.
  - Run Kani / Verus proof suites on `crates/hal` primitives and multi-tenant isolation invariants as proofs are added.
- **3. AWS Bare-Metal Acceptance Testing (Source of Truth for Hardware)**:
  - Hardware-facing milestones (UEFI boot + `ExitBootServices`, ACPI/SMP bring-up, NVMe, AWS ENA networking, IOMMU, KPTI/core-scheduling, and production `justrust`/Jcode benchmarks) MUST be verified on **real disposable AWS Nitro `.metal` instances** (UEFI AMI/EBS image boot, automated EC2 serial console / network health checks, and mandatory bounded-TTL auto-termination so test instances never leak spend).
- **Formatting**:
  - Run `cargo fmt` before committing. Keep builds warning-free.

### Milestone Discipline
- Every milestone or subsystem change MUST add or extend an automated test (QEMU boot test, host unit test, formal proof, and/or AWS bare-metal verification harness) proving the behavior end-to-end.
- Keep `docs/ARCHITECTURE.md` and `README.md` milestone checkboxes up to date when a milestone lands.

---

## Git Workflow

- Work directly on `main`. Do not create branches or git worktrees unless explicitly requested by the user.
- Commit and push small, working, verified increments as you go.
- Use the user's configured Git identity (Jeremy Huang). Never override `user.name` or `user.email`.
