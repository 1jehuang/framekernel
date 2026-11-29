# rust-kernel

A **multi-tenant, snapshot-native, Linux-ABI sandbox OS** written in Rust using a **framekernel** architecture.

## Why `rust-kernel`?

Running untrusted cloud workloads on Linux + microVMs (Firecracker / Cloud Hypervisor) forces painful compromises:
- **Duplicated kernels and page caches** per tenant (high idle RAM floor, `virtio-pmem`/DAX hacks to share toolchains).
- **Coarse, slow memory & CPU sharing** (`virtio-balloon` shrink-before-grow latency, OOM risk under spiky `rustc`/linker loads, vCPU hotplug delays).
- **Bolted-on snapshots and workspaces** (`overlayfs` + fragile `CRIU` hacks instead of native CoW branching and freeze/thaw).
- **30M+ lines of C kernel attack surface** if you try to drop VMs and share a Linux kernel directly.

`rust-kernel` attacks these bottlenecks directly from the kernel up for two target workloads, supporting both **Cloud Hypervisor KVM microVMs** (immediate production path with hardware isolation, `virtio-balloon` free page reporting, and `virtio-pmem`/DAX shared toolchains) and **direct bare-metal multi-tenant hosts**:
1. **Jcode Serverless Execution Environments**: Ephemeral workspaces (`jcode server exec-worker`, `bash`, `git`, `rg`, `python`, `node`, stdio MCPs, shell hooks) with continuous active-CPU accounting, aggressive idle RAM reclamation, O(1) CoW snapshots/rollback, and millisecond freeze/thaw (with automatic CSPRNG re-seeding on fork).
2. **`justrust-cloud` Multi-Tenant Build Hosts**: Bursty Rust builds (`jr-rustc`, `jr-cargo`, `wild`/`mold`, `cargo test`) with fast syscalls/page-cache, `virtio-pmem`/DAX zero-copy shared toolchains, `bwrap`-compatible mount/user namespaces, and `cgroup v2` (`cpu.stat`) telemetry.

## Architecture Overview

```mermaid
graph TD
    U[Unmodified Linux x86_64 Binaries: bash, git, python, jr-rustc, jcode exec-worker] --> A[Linux x86_64 ABI Layer]
    A --> K[Core Framekernel - #!forbid unsafe_code: mm, sched, tenant, vfs/cas, snapshot, net]
    K -->|Zero-Cost Static Dispatch| H[crates/hal - Isolated unsafe: x86_64 Arch + VirtIO/Cloud Drivers]
    H --> M[QEMU / KVM / Bare-Metal Cloud Hosts]
```

- **`crates/hal`**: Hardware Abstraction Layer (`no_std`). The sole `unsafe` boundary for CPU, MMU, traps, usercopy, serial, and VirtIO/cloud device drivers.
- **`crates/kernel`**: Core OS (`no_std`, `#![forbid(unsafe_code)]`). Unified memory manager, work-conserving scheduler with core scheduling, CAS/CoW VFS, snapshot engine, and Linux x86_64 ABI.
- **`crates/boot-uefi`**: Minimal `x86_64-unknown-uefi` boot stub handing off to `kernel::kmain`.

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the complete subsystem design and [AGENTS.md](AGENTS.md) for development invariants.

## Prerequisites

- Rust toolchain with `x86_64-unknown-uefi` and `x86_64-unknown-none` targets:
  ```sh
  rustup target add x86_64-unknown-uefi x86_64-unknown-none
  ```
- QEMU (`qemu-system-x86_64`) and OVMF UEFI firmware (`/usr/share/edk2/x64/OVMF_CODE.4m.fd` or `/usr/share/ovmf/x64/OVMF_CODE.4m.fd`).

## Quick Start

Build the UEFI image and boot it in QEMU:

```sh
./scripts/run-qemu.sh
```

Expected output:

```text
[rust-kernel] boot ok (framekernel, safe core)
[rust-kernel] milestone M0: UEFI -> HAL -> safe kernel -> COM1 serial
[rust-kernel] exiting QEMU cleanly
```

## Milestone Roadmap

- [x] **M0: Boot & Serial Bring-up** (UEFI -> HAL -> safe kernel -> COM1 serial -> clean QEMU exit)
- [ ] **M1: Memory & Traps** (UEFI memory map + `ExitBootServices`, GDT/TSS/IDT, HHDM paging, buddy allocator, kernel heap, LAPIC timer)
- [ ] **M2: First Linux Userspace** (Ring 3, ELF64 loader, `syscall`/`sysret`, `copy_from_user`, static Linux binary)
- [ ] **M3: Interactive Shell & CoW VFS** (Preemptive scheduler, `clone`/`execve`/`wait4`, pipes, signals, CAS/CoW VFS, static BusyBox)
- [ ] **M4: Real Linux Tooling** (Dynamic ELF `musl`/`glibc`, `mmap` CoW, `futex`, `epoll`, mount/user namespaces for `bwrap`, `cgroup v2` `cpu.stat`, VirtIO-blk/net/vsock/rng, `git`, `python`, `jcode server exec-worker`, LTP)
- [ ] **M5: Cloud Hypervisor Elastic & Snapshots** (Cloud Hypervisor ~100ms boot, `virtio-balloon` free page reporting, `virtio-pmem`/DAX shared root/toolchain, quiesce/freeze/thaw with RNG re-seed on fork, continuous active-CPU accounting)
- [ ] **M6: `justrust` Production & Bare-Metal** (`jr-rustc`/`jr-cargo`/`mold` workloads in Cloud Hypervisor; bare-metal core scheduling / no cross-tenant SMT, NVMe + AWS ENA drivers)
