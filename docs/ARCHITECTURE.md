# Architecture

## Design Model: Framekernel

`rust-kernel` uses a **framekernel** architecture:
- All `unsafe` hardware access (assembly, port I/O, MMIO, page tables, traps, context switching) is isolated inside `crates/hal`.
- The core kernel (`crates/kernel`) compiles with `#![forbid(unsafe_code)]` and builds OS subsystems on top of safe HAL abstractions.
- Hot-path HAL interfaces use compile-time static dispatch (`#[cfg(target_arch = ...)]`, generics, inlining) for zero runtime overhead.

## Core Goals

1. **Multi-tenant isolation without nested VMs**: memory-safe Rust kernel, per-tenant address spaces, core scheduling (no cross-tenant SMT), and strict per-tenant quotas.
2. **Instant elastic CPU/RAM bursting**: unified physical frame allocator and work-conserving scheduler with zero VM ballooning.
3. **Shared read-only page cache + CAS/CoW VFS**: mount workspaces in milliseconds, O(1) snapshot/branch/rollback, zero duplicated toolchain pages across tenants.
4. **Serializable freeze/thaw**: suspend idle sandboxes (memory + FDs + VFS delta) to object storage and resume in milliseconds.
5. **Scoped Linux x86_64 ABI**: run unmodified Linux CLI/server binaries (`bash`, `git`, `rg`, `python`, `node`, `rustc`, `jcode server exec-worker`).

## Milestones

- [x] **M0: Boot & Serial Bring-up** — UEFI boot in QEMU, COM1 UART logging, `#![forbid(unsafe_code)]` kernel entry, clean QEMU exit.
- [ ] **M1: Memory & Traps** — GDT/IDT, physical frame allocator, 4-level paging, kernel heap, timer interrupts.
- [ ] **M2: First Linux Userspace** — Ring 3 transition, ELF64 loader, `syscall`/`sysret`, `write`/`exit` running a static Linux binary.
- [ ] **M3: Interactive Shell** — `clone`/`execve`/`wait4`, pipes, CoW VFS (`ramfs` + CAS layer), TTY running static BusyBox.
- [ ] **M4: Real Workloads** — Dynamic ELF (`musl`/`glibc`), `mmap`/CoW, `futex`, signals, `epoll`, VirtIO-blk/net, `jcode server exec-worker` & `rustc`.
