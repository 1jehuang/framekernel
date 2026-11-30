# rust-kernel

A **multi-tenant, snapshot-native, Linux-ABI sandbox OS** written in Rust using a **framekernel** architecture.

## Why `rust-kernel`?

Running untrusted cloud workloads on Linux + microVMs (Firecracker / Cloud Hypervisor) forces painful compromises:
- **Duplicated kernels and page caches** per tenant (high idle RAM floor, `virtio-pmem`/DAX hacks to share toolchains).
- **Coarse, slow memory & CPU sharing** (`virtio-balloon` shrink-before-grow latency, OOM risk under spiky `rustc`/linker loads, vCPU hotplug delays).
- **Bolted-on snapshots and workspaces** (`overlayfs` + fragile `CRIU` hacks instead of native CoW branching and freeze/thaw).
- **30M+ lines of C kernel attack surface** if you try to drop VMs and share a Linux kernel directly.

`rust-kernel` attacks these bottlenecks directly on **AWS bare-metal x86_64 hosts** (Nitro `.metal` instances such as `c8a.metal-24xl` / `c8i.metal`; no nested microVMs, no `virtio-balloon`, no `virtio-pmem`), combining a `#![forbid(unsafe_code)]` **framekernel** with **formal verification** (Kani/Verus) and hardware side-channel mitigations (core scheduling, KPTI/PCID, IOMMU). Local development uses QEMU/OVMF, and hardware milestones are verified directly on disposable AWS `.metal` instances. First target workloads:
1. **Jcode Serverless Execution Environments**: Ephemeral workspaces (`jcode server exec-worker`, `bash`, `git`, `rg`, `python`, `node`, stdio MCPs, shell hooks) with continuous active-CPU accounting, ~0 idle RAM footprint, O(1) CoW snapshots/rollback, and millisecond freeze/thaw (with automatic CSPRNG re-seeding on fork).
2. **`justrust-cloud` Multi-Tenant Build Hosts**: Bursty Rust builds (`jr-rustc`, `jr-cargo`, `wild`/`mold`, `cargo test`) with instant microsecond core/RAM bursting, a single shared read-only CAS page cache, `bwrap`-compatible mount/user namespaces, and `cgroup v2` (`cpu.stat`) telemetry.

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
- [ ] **M1: Memory, Traps & AWS Bare-Metal Boot** (UEFI memory map + `ExitBootServices`, GDT/TSS/IDT, HHDM paging, buddy allocator, kernel heap, LAPIC timer, ACPI/SMP, verified on QEMU & disposable AWS `.metal`)
- [ ] **M2: First Linux Userspace** (Ring 3, ELF64 loader, `syscall`/`sysret`, `copy_from_user`, static Linux binary on QEMU & AWS `.metal`)
- [ ] **M3: Interactive Shell, CoW VFS & NVMe** (Preemptive SMP scheduler, `clone`/`execve`/`wait4`, pipes, signals, CAS/CoW VFS, NVMe driver, static BusyBox)
- [ ] **M4: Real Linux Tooling & AWS ENA** (Dynamic ELF `musl`/`glibc`, `mmap` CoW, `futex`, `epoll`, mount/user namespaces for `bwrap`, `cgroup v2` `cpu.stat`, AWS ENA NIC, `git`, `python`, `jcode server exec-worker`, LTP)
- [ ] **M5: Multi-Tenant, Verification & Freeze/Thaw** (Quotas, core scheduling / no cross-tenant SMT, KPTI + `IBPB`/`VERW`, IOMMU, shared CAS page cache, snapshot freeze/thaw with RNG re-seed on fork, Kani/Verus formal proofs)
- [ ] **M6: Production `justrust` & Jcode on AWS `.metal`** (`jr-rustc`/`jr-cargo`/`mold` and `jcode server exec-worker` multi-tenant workloads on AWS `c8a.metal-24xl`)

## License

`rust-kernel` is dual-licensed:

- **Open Source**: Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** (see [LICENSE](LICENSE)). Personal use, academic use, and open-source use under AGPL-3.0 are free.
- **Commercial License**: If you want to use, modify, or integrate `rust-kernel` in a proprietary product or commercial network service without complying with AGPL-3.0's copyleft source-disclosure requirements, a separate commercial license is available. Contact the maintainer for commercial licensing terms.
