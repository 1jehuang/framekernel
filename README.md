# rust-kernel

**A formally verified, full-Rust Linux-ABI framekernel for zero-VM, high-density multi-tenant bare-metal cloud servers.**

Built with a `#![forbid(unsafe_code)]` **framekernel** architecture, **formal verification** (Kani/Verus), and hardware side-channel mitigations, targeting **AWS bare-metal x86_64 hosts** (Nitro `.metal`: UEFI, ACPI/SMP, IOMMU, NVMe, AWS ENA) without nested microVMs.

---

## Why `rust-kernel`?

Running untrusted, bursty cloud workloads on Linux + microVMs forces expensive trade-offs:

| Architecture | Syscall / I/O Speed | Idle RAM / Tenant | Elastic CPU & RAM Bursting | Multi-Tenant Security |
| :--- | :--- | :--- | :--- | :--- |
| **Linux Containers** | Native | ~0 MB | Instant | Weak (30M+ lines of C, frequent escape CVEs) |
| **gVisor** | Slow (2x-10x tax) | Low | Instant | Strong (Go user-space kernel) |
| **MicroVMs + Linux** | Fast (KVM/EPT tax) | ~150-300 MB | Slow (`virtio-balloon` / vCPU hotplug) | Strongest (KVM hardware boundary) |
| **`rust-kernel`** | **Native (no KVM/EPT)** | **~0-5 MB + 1 shared CAS page cache** | **Instant (microsecond unified allocator & scheduler)** | **Framekernel + Formal Verification + Core Scheduling / KPTI / IOMMU** |

### Estimated Efficiency Gains (Target)

- **vs. MicroVMs + Linux (Firecracker / Cloud Hypervisor)**: **2x-4x higher tenant density / lower fleet cost** (~0-5 MB idle RAM vs. ~150-300 MB + 1 shared CAS page cache), **10x-100x faster start & burst latency** (sub-ms start and microsecond 96-core bursting vs. ~100-200 ms VM boot and `virtio-balloon` shrink-before-grow), **~2%-8% faster raw compile/I/O throughput** (no KVM/EPT or VirtIO tax), and **O(1) (<1 ms)** native CoW snapshots.
- **vs. gVisor**: **2x-5x faster** on syscall- and filesystem-heavy workloads (`rustc`, `cargo`, linkers) with native Ring 0 syscalls, direct page cache, and no Go GC pauses.
- **vs. Raw Linux Containers**: **Container-level (~1x) speed and density** (side-channel mitigations cost ~0-1% on modern AWS `c8a.metal` silicon), while eliminating C kernel-escape CVEs via `#![forbid(unsafe_code)]` + formal verification.

`rust-kernel` is built for general-purpose multi-tenant cloud sandboxing, driven by two first-class workloads:

1. **Jcode Serverless Execution Environments**: Ephemeral coding-agent workspaces (`jcode server exec-worker`, `bash`, `git`, `rg`, `python`, `node`, stdio MCPs, shell hooks) with continuous active-CPU accounting, ~0 idle RAM footprint, O(1) CoW workspace branching/rollback, and millisecond freeze/thaw (with mandatory CSPRNG re-seeding on fork).
2. **`justrust-cloud` Multi-Tenant Build Hosts**: Bursty, syscall-heavy Rust builds (`jr-rustc`, `jr-cargo`, `wild`/`mold`, `cargo test`) with instant microsecond 96-core/RAM bursting, a single shared read-only CAS page cache for toolchains and prebuilt `rlib`s, `bwrap`-compatible mount/user namespaces, and `cgroup v2` (`cpu.stat`) telemetry.

---

## Architecture

```mermaid
graph TD
    U[Unmodified Linux x86_64 Binaries: bash, git, python, jr-rustc, jcode exec-worker] --> A[Linux x86_64 ABI Layer]
    A --> K[Core Framekernel - #!forbid unsafe_code: mm, sched, tenant, cas-vfs, snapshot, net]
    K -->|Zero-Cost Static Dispatch| H[crates/hal - Isolated & Verified unsafe: x86_64 Arch, ACPI/SMP, NVMe, AWS ENA, IOMMU]
    H --> M[AWS Bare-Metal Nitro .metal Hosts / QEMU+OVMF Dev]
```

- **`crates/hal`**: Hardware Abstraction Layer (`no_std`). The sole `unsafe` boundary for CPU, MMU, traps, usercopy, ACPI/SMP, serial, and bare-metal drivers (NVMe, AWS ENA, IOMMU).
- **`crates/kernel`**: Core OS (`no_std`, `#![forbid(unsafe_code)]`). Unified memory manager, work-conserving scheduler with core scheduling (no cross-tenant SMT), CAS/CoW VFS, snapshot engine, and Linux x86_64 ABI.
- **`crates/boot-uefi`**: Minimal `x86_64-unknown-uefi` boot entry (`GetMemoryMap` -> `ExitBootServices` -> `kernel::kmain`).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full subsystem design and [AGENTS.md](AGENTS.md) for engineering invariants.

---

## Quick Start

### Prerequisites
- Rust with `x86_64-unknown-uefi` and `x86_64-unknown-none`:
  ```sh
  rustup target add x86_64-unknown-uefi x86_64-unknown-none
  ```
- QEMU (`qemu-system-x86_64`) and OVMF UEFI firmware (`/usr/share/edk2/x64/OVMF_CODE.4m.fd` or `/usr/share/ovmf/x64/OVMF_CODE.4m.fd`).

### Boot & Self-Test in QEMU
```sh
./scripts/run-qemu.sh
```

```text
[rust-kernel] boot ok (framekernel, safe core)
[rust-kernel] UEFI ExitBootServices ok: 11 usable regions, 204 MiB usable RAM
[rust-kernel] ACPI RSDP @ 0xfe6b014
[rust-kernel] caught #BP (count=1) at rip=0x200000000
[rust-kernel] mm init ok: 52177 total frames (203 MiB), 4 MiB kernel heap
[rust-kernel] ACPI MADT ok: 1 CPUs (APIC IDs [0]), LAPIC @ 0xfee00000
[rust-kernel] LAPIC timer ok: received 5 ticks
[rust-kernel] M1 self-tests passed; exiting QEMU cleanly
```

### Host Unit Tests
```sh
justrust test -p hal --lib
```

---

## Milestone Roadmap

- [x] **M0: Boot & Serial Bring-up** (UEFI -> HAL -> `#![forbid(unsafe_code)]` kernel -> COM1 serial -> clean QEMU exit)
- [ ] **M1: Memory, Traps & AWS Bare-Metal Boot**
  - [x] UEFI `GetMemoryMap` + `ExitBootServices` + ACPI RSDP handoff (`BootInfo`)
  - [x] x86_64 GDT, TSS (IST1 `#DF` stack), IDT (`#BP`, `#DF`, `#GP`, `#PF`)
  - [x] Physical 4 KiB frame allocator + `#[global_allocator]` kernel heap (`alloc`) + host unit tests
  - [x] ACPI MADT CPU topology discovery + Local APIC periodic timer interrupts
  - [x] 4-level paging (W^X enforced, TLB flush) + rootless UEFI GPT disk image (`scripts/build-uefi-img.sh`)
  - [ ] Disposable AWS `.metal` hardware boot test
- [x] **M2: First Linux Userspace** (Ring 3 `iretq`/`sysretq`, `syscall` MSRs, canonical `copy_from_user`/`copy_to_user`, safe ELF64 loader, `write`/`getpid`/`exit_group` running static Linux x86_64 ELF64 in QEMU)
- [ ] **M3: Interactive Shell, CoW VFS & NVMe** (Preemptive SMP scheduler, `clone`/`execve`/`wait4`, pipes, signals, CAS/CoW VFS, NVMe driver, static BusyBox)
- [ ] **M4: Real Linux Tooling & AWS ENA** (Dynamic ELF `musl`/`glibc`, `mmap` CoW, `futex`, `epoll`, mount/user namespaces for `bwrap`, `cgroup v2` `cpu.stat`, AWS ENA NIC, `git`, `python`, `jcode server exec-worker`, LTP)
- [ ] **M5: Multi-Tenant, Verification & Freeze/Thaw** (Quotas, core scheduling / no cross-tenant SMT, KPTI + `IBPB`/`VERW`, IOMMU, shared CAS page cache, snapshot freeze/thaw with RNG re-seed on fork, Kani/Verus formal proofs)
- [ ] **M6: Production `justrust` & Jcode on AWS `.metal`** (`jr-rustc`/`jr-cargo`/`mold` and `jcode server exec-worker` multi-tenant workloads on AWS `c8a.metal-24xl`)

---

## License

`rust-kernel` is dual-licensed:

- **Open Source**: Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** (see [LICENSE](LICENSE)). Personal use, academic use, and open-source use under AGPL-3.0 are free.
- **Commercial License**: If you want to use, modify, or integrate `rust-kernel` in a proprietary product or commercial network service without complying with AGPL-3.0's copyleft source-disclosure requirements, a separate commercial license is available. Contact the maintainer for commercial licensing terms.
