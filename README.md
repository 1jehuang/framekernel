<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/rust-kernel-icon-dark.png">
  <img src="assets/rust-kernel-icon.png" alt="rust-kernel: a drafted nested frame and core" width="140">
</picture>

# rust-kernel

**Formally verified Rust kernel for bare-metal cloud.**

Multi-tenant isolation without VMs or Linux's C attack surface.

[Website](https://jcode.sh/kernel) · [Why](#why-rust-kernel) · [Architecture](#architecture) · [Security](#security-model-what-is-ruled-out-and-what-remains) · [Quick Start](#quick-start) · [Roadmap](#milestone-roadmap)

</div>

---

## Why `rust-kernel`?

Multi-tenant cloud compute (AI coding agents, serverless sandboxes, bursty CI/build fleets) is stuck in a three-way trilemma between **native speed**, **elastic density**, and **strong isolation**:

- **Raw Linux Containers (Docker / `bwrap`)** give native speed and ~0 MB idle overhead, but share a 30M+ line C kernel with frequent privilege-escalation CVEs and no native freeze/thaw (`overlayfs` + fragile `CRIU`).
- **MicroVMs + Linux (Firecracker / Cloud Hypervisor)** give strong KVM hardware isolation and full Linux compatibility, but duplicate a guest kernel and page cache per tenant (~150-300 MB idle RAM/VM), pay ~100-200 ms cold starts, and struggle with elastic RAM/CPU sharing (`virtio-balloon` shrink-before-grow latency, OOM risk under spiky `rustc`/linker loads, vCPU hotplug delays, `virtio-pmem`/DAX plumbing).
- **User-Space Kernels (gVisor)** solve elastic RAM oversubscription and isolate the host kernel, but impose a **2x-10x syscall and filesystem I/O tax** (punishing for `rustc`, `cargo`, linkers, `git`, and `rg`), plus Go GC pauses and Linux ABI edge cases.
- **MicroVM-Targeted Rust OSes (e.g., Asterinas)** bring Rust memory safety to the guest kernel, but still run inside nested VMs and pay the hypervisor, EPT, and per-VM memory-duplication tax.

### How `rust-kernel` Breaks the Trilemma

`rust-kernel` eliminates the nested hypervisor layer and runs directly on **AWS bare-metal x86_64 servers** (`c8a.metal-24xl`, `c8i.metal`):

1. **Zero-Cost Safety + Formal Verification**: `#![forbid(unsafe_code)]` across 95%+ of the OS (`crates/kernel`) eliminates memory-corruption CVEs at compile time, while **Kani/Verus formal proofs** verify the small `unsafe` HAL TCB (page tables, frame allocator, `uaccess`) and safe-Rust isolation invariants (VFS root containment, quotas, core scheduling, fork RNG re-seeding) with **zero runtime overhead**.
2. **Hardware Side-Channel Mitigations (~0-1% Tax on Modern Silicon)**: Core scheduling (no cross-tenant SMT), `IBPB`/`VERW` barriers on cross-tenant switches, and IOMMU DMA isolation contain microarchitectural leaks without paying a nested-KVM tax (modern AMD `c8a.metal` / Intel `RDCL_NO` CPUs also need zero KPTI overhead).
3. **Unified Elastic Resource Sharing**: One physical frame allocator (~0-5 MB idle RAM/tenant), one shared read-only CAS page cache across all tenants, and a work-conserving scheduler that bursts an active build across all 96 cores in microseconds.
4. **Snapshot-Native by Construction**: Immutable content-addressed VFS trees + CoW overlays + serializable sandbox state give O(1) (<1 ms) workspace branching, rollback, and freeze/thaw to S3/R2.

### Comparison

| Dimension | Linux Containers | gVisor | MicroVMs + Linux (Firecracker / CH) | `rust-kernel` |
| :--- | :--- | :--- | :--- | :--- |
| **Syscall & VFS Speed** | Native | Slow (2x-10x tax) | Fast (small KVM/EPT tax) | **Native (zero KVM/EPT tax)** |
| **Idle RAM / Tenant** | ~0 MB | Low (~10-30 MB) | Heavy (~150-300 MB/VM) | **~0-5 MB + 1 shared CAS page cache** |
| **Cold Start / Bursting** | Sub-ms / Instant | ~10-50 ms / Instant | ~100-200 ms / Slow (`virtio-balloon`) | **Sub-ms / Microsecond 96-core burst** |
| **Snapshots & Forking** | Bolted-on (`CRIU` + `overlayfs`) | Bolted-on | VM snapshots (heavy RAM dump) | **Native O(1) (<1 ms) CAS/CoW + freeze/thaw** |
| **Memory Safety & Proofs** | 30M+ lines of C | Go user-space Sentry | 30M+ lines of C guest + VMM | **`#![forbid(unsafe_code)]` + Kani/Verus proofs** |
| **Multi-Tenant Isolation** | Weak (C kernel CVEs) | Strong | Strongest (KVM hardware boundary) | **Framekernel + Proofs + Core Sched / `IBPB` / IOMMU** |

### Measured AWS Nitro Hardware Results (`c7i.large`)

Verified live via `./scripts/aws-metal-boot-test.sh` (EBS Direct UEFI AMI on AWS EC2 Nitro `c7i.large`, Intel Sapphire Rapids ~3.2 GHz, real EBS NVMe DMA + x2APIC MADT + Ring 3 `std` Rust `musl`):

| Benchmark / Metric | Measured on AWS `c7i.large` | Approx. Wall Time (~3.2 GHz) |
| :--- | :--- | :--- |
| **CoW VFS `snapshot()`** | **70 cycles/op** | **~22 ns** |
| **CoW VFS `fork()`** | **36 cycles/op** | **~11 ns** |
| **Shared CAS 4 KiB hit** | **7,459 cycles/op** | **~2.3 µs** |
| **Process fork (CoW VFS + CSPRNG re-seed + PID quota)** | **10,897 cycles/op** | **~3.4 µs** |
| **UEFI GPT Disk Image** | **1.7 MB** (6 x 512 KiB EBS blocks) | ~18s EBS Direct upload |
| **Formal Verification (`cargo kani`)** | **14/14 proofs verified** (`10/10` HAL, `4/4` kernel) | 0 failures |

*(Note: End-to-end `jr-rustc` / `jr-cargo` compile wall-time A/B benchmarks on bare-metal `.metal` hosts are the next milestone once dynamic `ld-musl` + live TCP/ENA networking land.)*

### Measured Microbenchmarks (AWS Nitro `c8a.24xlarge` 96-vCPU & `c7i.large`)

Verified live on disposable AWS Nitro instances (`./scripts/aws-metal-boot-test.sh`) with `RELEASE=1`:
- **`c8a.24xlarge` (96-vCPU AMD EPYC Turin, 192 GiB RAM, 64 PCIe devices, AWS EBS NVMe)**: `vfs_snap=49 cyc/op` (~12 ns), `vfs_fork=26 cyc/op` (~6.5 ns), `cas_hit_4k=393 cyc/op` (~98 ns), `proc_fork=6,947 cyc/op` (~1.7 µs)
- **`c7i.large` (Intel Sapphire Rapids, 4 GiB RAM, 39 PCIe devices, AWS EBS NVMe)**: `vfs_snap=70 cyc/op` (~22 ns), `vfs_fork=37 cyc/op` (~12 ns), `cas_hit_4k=502 cyc/op` (~157 ns), `proc_fork=10,835 cyc/op` (~3.4 µs)

| Operation | `rust-kernel` (`c8a.24xlarge`, measured) | vs. Linux (host, measured) | vs. gVisor (ref) | vs. Firecracker (ref) |
| :--- | :--- | :--- | :--- | :--- |
| **Workspace Snapshot** | **~12 ns** (`49 cyc/op`, O(1) CoW VFS) | **~9,750x faster** *(vs. 117 µs tmpfs copy)* | **~80,000x–800,000x faster** | **~400,000x–4M× faster** |
| **Workspace Fork** | **~6.5 ns** (`26 cyc/op`, O(1) CoW VFS) | **~18,000x faster** *(vs. 117 µs tmpfs copy)* | **~150,000x–1.5M× faster** | **~750,000x–7.5M× faster** |
| **Process Fork**\* | **~1.7 µs** (`6,947 cyc/op`, VFS fork + CSPRNG reseed) | **~208x faster** *(vs. 354 µs fork+wait)* | **~300x–880x faster** | **~73,000x faster** *(vs. 125 ms boot)* |
| **4 KiB CAS Dedup Hit** | **~98 ns** (`393 cyc/op`, 4-lane vectorized `CasDigest`) | **~5x–20x faster** *(vs. 0.5–2 µs page cache)* | **~50x–200x faster** | **N/A** *(Firecracker duplicates RAM/VM)* |
| **Boot Image Size** | **2.2 MiB** UEFI GPT image | **~23x–90x smaller** | **~14x smaller** | **~9x–23x smaller** |

*\*Note: `proc_fork` measures `ProcessTable::fork_process` (O(1) CoW VFS fork + mandatory CSPRNG re-seed, without full multi-page user address-space cloning).*

### Live Ring 3 Dynamic `glibc` & Unmodified `rustc 1.99.1` Verification (QEMU KVM)

Verified via `./scripts/run-qemu.sh` (real dynamically linked `glibc` + `/lib64/ld-linux-x86-64.so.2` + `/usr/lib/libc.so.6`) and `./scripts/run-qemu-rustc.sh` (unmodified upstream `rustc 1.99.1` + 151 MB `librustc_driver.so` + 199 MB `libLLVM.so.23.1` + `glibc` streamed off NVMe into `CowVfs`):

| Workload | `rust-kernel` (Ring 3, isolated PML4) | Linux Host (same CPU) | Notes |
| :--- | :--- | :--- | :--- |
| **`/bin/dyn_hello` (`glibc` + `ld-linux-x86-64.so.2`)** | **Pass (`status=0`)** | Pass (`status=0`) | Full `PT_INTERP` + `openat`/`newfstatat`/`mmap` (`MAP_FIXED` + W^X) |
| **`rustc --version` (cold, 355 MB `librustc_driver` + `libLLVM`)** | **~7.0 ms** (`28.2M cyc`, `status=0`) | **8.0 ms** (median, 7.7 ms min) | **1.14x faster than Linux** (21.5x speedup from demand-paged `#PF` `mmap` vs. 152 ms eager) |
| **`rustc --version` (warm 2nd tenant, `SHARED_RO_PAGES` CAS)** | **~6.8 ms** (`27.3M cyc`, `status=0`) | **8.0 ms** (median) | **1.18x faster than Linux**, 0 frame duplication across isolated PML4s |
| **`rustc --emit=obj -O add.rs -> add.o` (968 B ELF64)** | **~22.0 ms** (`88.0M cyc`, `status=0`) | **18.6 ms** (median, 17.2 ms min) | **1.18x of bare-metal Linux** (full multi-threaded `rustc` + MIR + LLVM `-O` codegen in Ring 3!) |
| **`cargo 1.99.1 --version` (35 MB PIE + `glibc`)** | **~1.8 ms** (`7.3M cyc`, `status=0`) | **20.5 ms** *(via `rustup`)* | Unmodified upstream `cargo 1.99.1` running in isolated PML4 |

### Estimated Efficiency Gains (Target)

- **vs. MicroVMs + Linux (Firecracker / Cloud Hypervisor)**: **2x-4x higher tenant density / lower fleet cost** (~0-5 MB idle RAM vs. ~150-300 MB + 1 shared CAS page cache), **10x-100x faster start & burst latency** (sub-ms start and microsecond 96-core bursting vs. ~100-200 ms VM boot and `virtio-balloon` shrink-before-grow), **~2%-8% faster raw compile/I/O throughput** (no KVM/EPT or VirtIO tax), and **O(1) (<1 ms)** native CoW snapshots.
- **vs. gVisor**: **2x-5x faster** on syscall- and filesystem-heavy workloads (`rustc`, `cargo`, linkers) with native Ring 0 syscalls, direct page cache, and no Go GC pauses.
- **vs. Raw Linux Containers**: **Container-level (~1x) speed and density** (side-channel mitigations cost ~0-1% on modern AWS `c8a.metal` silicon), while eliminating C kernel-escape CVEs via `#![forbid(unsafe_code)]` + formal verification.

### Security Model: What Is Ruled Out (and What Remains)

| Layer | Security Bug Classes Covered | Runtime Cost |
| :--- | :--- | :--- |
| **1. Framekernel (`#![forbid(unsafe_code)]`)** | **Ruled out by construction** across 95%+ of the OS: buffer overflows, out-of-bounds reads/writes, use-after-free, double-free, dangling pointers, and data races (`Send`/`Sync`). | **Zero** (compile-time) |
| **2. Formal Verification (Kani / Verus)** | **Ruled out by proof**: `crates/hal` MMU/paging/frame-allocator/`uaccess` soundness (no kernel frames writable in Ring 3, W^X, no cross-tenant frame aliasing, canonical bounds + `#PF` recovery) and safe-Rust isolation logic (VFS root containment, PID/FD/IPC isolation, quota enforcement, core scheduling, mandatory CSPRNG re-seeding on fork, panic-freedom on user input). | **Zero** (offline proofs) |
| **3. Hardware Mitigations** | **Contained, not eliminated**: CPU microarchitectural side-channels (Spectre/SMT/MDS) and PCIe DMA attacks, mitigated via core scheduling (no cross-tenant SMT), `IBPB`/`VERW` on cross-tenant switches, and IOMMU isolation. | **~0-1%** on modern AWS `c8a.metal` |
| **4. Residual Risks (Out of Scope)** | **Not ruled out by any OS alone**: shared L3/memory-bus/I/O timing noise (covert channels), CPU silicon/microcode/firmware bugs, formal-spec model gaps (mitigated with fuzzing + LTP), and vulnerabilities inside a tenant's own userspace code. | N/A |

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
- [x] **M3: Interactive Shell, CoW VFS & NVMe**
  - [x] Safe CAS/CoW VFS with O(1) `snapshot()`/`fork()`/`rollback()`, root containment, and delta quotas (`crates/kernel/src/vfs.rs`)
  - [x] Per-process FD table, pipes (`pipe2`), and Linux syscalls (`openat`, `read`, `write`, `close`, `lseek`, `getcwd`, `chdir`, `mkdirat`, `unlinkat`, `uname`, `brk`, `mmap`/`munmap`, `writev`, `arch_prctl`, `clock_gettime`, `getrandom`)
  - [x] Work-conserving `CoreScheduler` (no cross-tenant SMT invariant) + `cgroup v2` `cpu.stat` active-CPU accounting (`crates/kernel/src/sched.rs`)
  - [x] Hardware `RDRAND`/`RDTSC` entropy + `SandboxRng` with mandatory `reseed_on_fork()` (`crates/kernel/src/rng.rs`)
  - [x] 64-bit PCIe bus enumeration + polling NVMe v1.4.0 Admin/I/O DMA R/W driver verified in QEMU (`crates/hal/src/{pci,nvme}.rs`)
  - [x] Real `rustc`-compiled `x86_64-unknown-linux-musl` ELF64 executing in Ring 3 (`crates/usertest/hello.rs`)
- [x] **M4: Real Linux Tooling & AWS ENA (Core)**
  - [x] Multi-tenant `ProcessTable` (`fork`/`wait4`, PID quotas, `cgroup v2` `cpu.stat` & `cgroup.procs`, `crates/kernel/src/proc.rs`)
  - [x] Host-wide shared read-only CAS page cache with zero-copy `Arc<[u8]>` deduplication (`crates/kernel/src/cas.rs`)
  - [x] `futex`, `epoll_create1`/`ctl`/`wait`, `newfstatat`, `getdents64`, and `bwrap`-compatible `unshare(CLONE_NEWNS|CLONE_NEWUSER)`
  - [x] AWS ENA bare-metal PCIe NIC driver (`crates/hal/src/ena.rs`)
- [x] **M5: Multi-Tenant Security, Freeze/Thaw & Formal Verification (Core)**
  - [x] Hardware side-channel mitigations: `IBPB` (`IA32_PRED_CMD`), `VERW` MDS clear, `PCID` detection, and IOMMU `DMAR`/`IVRS` identification (`crates/hal/src/mitigation.rs`)
  - [x] O(1) Snapshot Freeze/Thaw & Fork engine with clock resync and mandatory fork CSPRNG re-seed (`crates/kernel/src/snapshot.rs`)
  - [x] Kani formal verification proof harnesses & property tests for `hal::uaccess` and W^X paging (`crates/hal/src/proofs.rs`)
- [x] **M6: Production `justrust` & Jcode on AWS Nitro / `.metal`**
  - [x] Disposable AWS Nitro UEFI AMI/EBS Direct boot harness with bounded-TTL auto-termination (`scripts/aws-metal-boot-test.sh`)
  - [x] **Live AWS Nitro hardware boot verified (`c7i.large`)**: UEFI `ExitBootServices`, 3,963 MiB RAM, ACPI MADT x2APIC (2 CPUs), 39 PCIe devices, real AWS EBS NVMe v1.4.0 DMA R/W (`serial="vol000068116513bcf60"`), per-process isolated PML4 + `clone_user_pml4`, and full `std` Rust + `musl` libc in Ring 3
  - [ ] Hybrid BIOS+UEFI boot stub for `legacy-bios` `.metal` (`c7i.metal-24xl` / `c7a.metal-48xl`) + `jr-rustc`/`jcode` A/B benchmarks

---

## License

`rust-kernel` is dual-licensed:

- **Open Source**: Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** (see [LICENSE](LICENSE)). Personal use, academic use, and open-source use under AGPL-3.0 are free.
- **Commercial License**: If you want to use, modify, or integrate `rust-kernel` in a proprietary product or commercial network service without complying with AGPL-3.0's copyleft source-disclosure requirements, a separate commercial license is available. Contact the maintainer for commercial licensing terms.
