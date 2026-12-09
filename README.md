<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/rust-kernel-icon-dark.png">
  <img src="assets/rust-kernel-icon.png" alt="Framekernel: a drafted nested frame and core" width="140">
</picture>

# Framekernel

**Rust framekernel for bare-metal cloud, with incremental formal verification.**

Multi-tenant isolation without VMs or Linux's C attack surface.

[Website](https://jcode.sh/kernel) · [Why](#why-framekernel) · [Architecture](#architecture) · [Security](#security-model-what-is-ruled-out-and-what-remains) · [Quick Start](#quick-start) · [Roadmap](#milestone-roadmap)

</div>

---

## Why Framekernel?

Multi-tenant cloud compute (AI coding agents, serverless sandboxes, bursty CI/build fleets) is stuck in a three-way trilemma between **native speed**, **elastic density**, and **strong isolation**:

- **Raw Linux Containers (Docker / `bwrap`)** give native speed and ~0 MB idle overhead, but share a 30M+ line C kernel with frequent privilege-escalation CVEs and no native freeze/thaw (`overlayfs` + fragile `CRIU`).
- **MicroVMs + Linux (Firecracker / Cloud Hypervisor)** give strong KVM hardware isolation and full Linux compatibility, but duplicate a guest kernel and page cache per tenant (~150-300 MB idle RAM/VM), pay ~100-200 ms cold starts, and struggle with elastic RAM/CPU sharing (`virtio-balloon` shrink-before-grow latency, OOM risk under spiky `rustc`/linker loads, vCPU hotplug delays, `virtio-pmem`/DAX plumbing).
- **User-Space Kernels (gVisor)** isolate the host kernel, but syscall translation, filesystem paths, runtime pauses and Linux ABI coverage can affect workloads. This repository has not measured a matched gVisor comparison.
- **MicroVM-Targeted Rust OSes (e.g., Asterinas)** bring Rust memory safety to the guest kernel, but still run inside nested VMs and pay the hypervisor, EPT, and per-VM memory-duplication tax.

### Design Goals: Addressing the Trilemma

Framekernel targets eliminating the nested hypervisor layer by running directly on **AWS bare-metal x86_64 servers** (`c8a.metal-24xl`, `c8i.metal`):

The following latency, memory and throughput goals are unmeasured at production workload scale. The implemented scheduler policy and process bookkeeping are not evidence of a working general-purpose concurrent process scheduler.

1. **Safe-Rust Boundary + Incremental Formal Verification**: `crates/kernel` enforces `#![forbid(unsafe_code)]`. Its memory-safety guarantees still depend on sound HAL APIs and dependencies. Existing **Kani harnesses** cover selected helpers, bounded executions and usercopy permission decisions. Proving the complete unsafe HAL and multi-tenant isolation remains a design goal, not an achieved certification. Source-linked Verus proofs cover selected production modules, including descriptor scans and firmware-table parsing. The outstanding release gates are in `docs/SERVERLESS-VERIFICATION-TODO.md`.
2. **Hardware Side-Channel Mitigations (Overhead Unmeasured)**: Core scheduling (no cross-tenant SMT), `IBPB`/`VERW` barriers on cross-tenant switches, and IOMMU DMA isolation contain microarchitectural leaks without paying a nested-KVM tax (modern AMD `c8a.metal` / Intel `RDCL_NO` CPUs also need zero KPTI overhead).
3. **Unified Elastic Resource Sharing**: One physical frame allocator (~0-5 MB idle RAM/tenant), one shared read-only CAS page cache across all tenants, and a work-conserving scheduler that bursts an active build across all 96 cores in microseconds.
4. **Snapshot-Native by Construction**: Immutable content-addressed VFS trees and CoW overlays let workspace branches share a root. Rollback switches roots, then synchronously frees discarded state; its work grows with the dirty delta. Sub-millisecond rollback and freeze/thaw to S3/R2 are targets, not established end-to-end guarantees.

### Acceptance Status (2026-12-01)

The architecture above is a design target, not a production-readiness or performance claim. Current acceptance is limited to the following:

**Security proof status:** P0 memory/privilege isolation is **not verified end to end**. Existing Kani harnesses cover selected helpers, models and bounded executions, not the complete unsafe HAL or multi-tenant isolation. The production usercopy permission walk now has implementation-connected harnesses, but raw-table ownership, mapping stability, full fault/assembly correctness, context transitions and DMA isolation remain open. Instruction-scoped fault classification now has proofs and real QEMU fault-injection coverage. See [the P0 obligation ledger](docs/P0-VERIFICATION.md) for exact scope and evidence. The full P0 to P3 verification plan (isolation, tenant containment, concurrency/snapshots, availability/efficiency) is in [docs/VERIFICATION-ROADMAP.md](docs/VERIFICATION-ROADMAP.md).

- **QEMU KVM**: dynamically linked Linux userspace, `rustc --version`, tiny `no_std` and `std`-using libraries compiled with `rustc --emit=obj`, and `cargo --version` have passed. A separate guest test compiles a `std` executable with `rustc`, links it with `ld.lld`, runs it and verifies the exact result `std_app total=85344 buckets=8`.
- **Offline Cargo build verified in QEMU KVM**: a locked two-crate workspace built with one job, compiled and ran `build.rs`, consumed its generated source, linked the app, and ran it with exact output `cargo_fixture total=85344 count=64`.
- **Local guest verification**: the compiler suite runs `cargo test` and builds a locked, vendored Jcode workload from source. The source-built worker passes the strict subprocess workflow below. This does not certify general Linux compatibility or production Jcode service performance.
- **AWS**: reported `c7i.large` and `c8a.24xlarge` boot/NVMe results are on **virtualized Nitro instances, not `.metal`**. The script name `aws-metal-boot-test.sh` does not establish bare-metal acceptance. Disposable `.metal` acceptance remains pending.
- **Networking**: `scripts/run-qemu-net.sh` verifies real external TX/RX, TCP and an HTTP/1.0 GET of a random nonce from a host HTTP server through QEMU's e1000 NIC and user-mode NAT, using the same generic `smoltcp` path (`smol_net::http_get`) intended for ENA. On AWS `c7i.metal-24xl` (2026-12-02, `BOOT_MODE=hybrid scripts/aws-metal-boot-test.sh`) the ENA driver obtained a VPC DHCP lease and completed real TCP/HTTP GETs to the Nitro instance metadata service over ENA, returning the instance's own id (harness-checked) and public IPv4.

### Recorded Microbenchmarks, Not Production Comparisons

Historical release-mode observations from virtualized Nitro instances:

| Operation | `c8a.24xlarge` (reported cycles/op) | `c7i.large` (reported cycles/op) |
| :--- | ---: | ---: |
| CoW VFS `snapshot()` | 49 | 70 |
| CoW VFS `fork()` | 26 | 37 |
| Shared CAS 4 KiB hit | 393 | 502 |
| `ProcessTable::fork_process` | 6,947 | 10,835 |

`ProcessTable::fork_process` measures bookkeeping, CoW VFS state and RNG reseeding, not full address-space cloning, child execution or `fork` + `wait`. These are narrow internal operations, not end-to-end workspace or process lifecycle benchmarks.

QEMU KVM observations also recorded `rustc --version` at 28.2M cycles (cold) and 27.3M cycles (warm), tiny optimized object generation at 88.0M cycles, and `cargo --version` at 7.3M cycles. **Dividing guest cycles by an assumed 4 GHz is not calibrated elapsed time.** Earlier AWS frequency-based nanosecond estimates likewise are not calibrated timings. Host subprocess wall time has different boundaries, including launcher costs in some runs, and cannot be used to calculate a speedup against these guest counters.

No Linux, gVisor or Firecracker speedup, density, fleet-cost or production throughput ratio has been established. Comparisons are unmeasured targets until equivalent workloads and timing boundaries are repeated on matched hardware with documented cache state and uncertainty.

### Production Acceptance Checklist (Pending Gates)

- [x] QEMU KVM: tiny `no_std` and `std`-using libraries produce objects with `rustc --emit=obj`.
- [x] QEMU KVM: `cargo --version` executes successfully.
- [x] Compile, link and run a guest executable, checking output and exit status.
- [x] Offline `cargo build` with a path dependency and guest build script, generated code consumed and executable output verified.
- [x] Offline `cargo test` and full vendored registry workload.
- [x] QEMU KVM, prebuilt Jcode worker: cancel a detached hook group, reap its shell and descendant, and complete a follow-up request. A second hook already running on the same worker returns its own successful result after the target disappears. This does not verify the service API or a guest Jcode build.
- [x] Build and execute the pinned Jcode worker in local QEMU/KVM, including bash/git/rg, concurrent reads, hook cancellation, peer isolation and both teardown rounds ([source and receipts](docs/traces/source-worker-hook-reaping.md)). AWS `.metal` Jcode acceptance remains open.
- [x] Verify the serialized `vfork` subset with end-to-end subprocess/exec/wait tests (`crates/usertest/vfork_accept.c`: exit codes, exec failure, pipe capture with EOF, `posix_spawn`, self-signal termination, `ECHILD`).
- [ ] Separately verify general scheduling and concurrency.
- [x] Verify external packet transmission and a real external HTTP/TCP exchange in QEMU (e1000 + user NAT, `scripts/run-qemu-net.sh`).
- [x] Verify ENA external packet transmission and a real external HTTP/TCP exchange on AWS metal (DHCP, DNS + HTTP GET of checkip.amazonaws.com over the internet matching the IMDS public IP, `c7i.metal-24xl`).
- [x] Narrow P0 proof increments: production usercopy permission/fault-classification decisions and bounded allocator reclamation/region-normalization cases, with Kani, hosted tests and real QEMU copy-fault regressions.
- [x] Further P0 hardening: bounded production copy-span traversal, checked 4K mapping admission/leaf encoding, and private context stack preparation/layout proofs. Full ownership, lifetime and assembly correctness remain open.
- [ ] Complete P0 ownership, mapping/usercopy/fault, privilege-transition and DMA isolation proofs. Passing the current harness suite does not close this gate.
- [x] Repeat workload acceptance on disposable AWS `.metal` with bounded-TTL termination (run 15, 780a03a, `c7i.metal-24xl` legacy BIOS, IOMMU on: NVMe rootfs, rustc, cargo build/test/run and the concurrency probe all exit 0; instance terminated, AMI/snapshots deleted). The Jcode guest workload is not included yet.
  - Matched data point (56b950b, **dev-profile (unoptimized) guest kernel**: all metal runs before 2d3bdf9 built boot-bios without `--release`, so these guest rows overstate kernel overhead; `c7i.metal-24xl`, guest legacy BIOS with `workload-bench` vs AL2023 6.18 with `scripts/aws-linux-baseline.sh` and the same `rustc-rootfs.tar` pinned to 1 CPU; 7 samples each after 1 warm-up; median [min-max] ms; guest ms from TSC at 2.4 GHz):

    | Workload | Framekernel IOMMU on | Framekernel IOMMU off | AL2023 |
    |---|---|---|---|
    | rustc std_app.rs (compile+link) | 278.6 [278.3-281.4] | 278.5 [278.2-281.4] | 68.7 [62.9-73.6] |
    | cargo build | 749.7 [749.2-749.8] | 750.3 [749.5-750.7] | 131.0 [130.1-132.6] |
    | cargo test (20) | 1515.5 [1514.6-1515.7] | 1516.4 [1515.0-1520.7] | 243.1 [241.6-245.7] |
    | cargo vendor test (30) | 3907.6 [3904.0-3913.2] | 3909.3 [3904.2-3912.4] (n=6, 1 line lost from the console) | 1505.4 [1503.3-1507.8] |
    | cargo proc-macro (35, `cargo run`) | 671.8 [671.6-673.3] | 672.7 [672.2-674.0] | 134.1 [133.5-134.6] |
    | concurrency probe (40) | 34.3 [34.3-34.4] | 34.3 [34.2-34.3] | 83.3 [80.6-160.9] |
    | lld-wrap --version (45) | 22.6 [22.4-23.2] | 22.5 [22.3-23.1] | 8.5 [8.3-9.2] |

    VT-d translation costs no measurable time on these workloads (on/off medians within 0.1%). The guest is 2.6x to 6.2x slower than Linux on the compile workloads and 2.4x faster on the concurrency probe. These numbers cover one instance per configuration and are not a general speed claim.
  - **Release-kernel data point** (821d7dd, `build profile: release`, IOMMU + ENA verdict gating on, `c7i.metal-24xl` legacy BIOS; AL2023 baseline from the 2d3bdf9 round on the same instance type and the same `rustc-rootfs.tar`, 1 CPU; n=7 after 1 warm-up; median [min-max] ms; guest per-workload split from the end-of-run `[bench-summary]` line):

    | Workload | Framekernel | guest user / syscall / fault ms | AL2023 |
    |---|---|---|---|
    | rustc std_app.rs (compile+link) | 102.8 [102.6-105.9] | 85.1 / 6.5 / 9.9 | 68.8 [63.0-74.6] |
    | cargo build | 213.7 [213.5-214.5] | 151.3 / 34.5 / 26.4 | 131.1 [130.1-133.3] |
    | cargo test (20) | 433.3 [433.0-433.8] | 306.6 / 72.7 / 52.5 | 242.1 [241.8-243.1] |
    | cargo vendor test (30) | 1809.7 [1808.2-1810.5] | 1558.9 / 136.9 / 111.8 | 1503.6 [1501.9-1505.0] |
    | cargo proc-macro (35) | 211.4 [211.1-211.8] | 151.4 / 34.3 / 24.1 | 134.2 [133.5-136.0] |
    | concurrency probe (40) | 21.9 [21.8-21.9] | 16.4 / 4.6 / 0.1 | 84.0 [81.6-196.5] |
    | lld-wrap --version (45) | 11.1 [10.9-11.5] | 8.4 / 1.0 / 1.1 | 8.4 [8.2-9.0] |

    The release guest is 1.2x to 1.8x slower than Linux on the compile workloads and 3.8x faster on the concurrency probe. Versus the previous 18e58a8 point, compile workloads are 1-3% faster; the concurrency probe is 7% slower (syscall 2.7 -> 4.6 ms). End-of-run verdict: VT-d attached=3, dma_ledger=96/4096, nvme_ok=2, ENA IMDS + internet HTTP ok. Most of the gap is user-mode time. One instance per configuration; not a general speed claim.
  - **Console cost note:** all guest rows above include synchronous COM1 UART output of each sample's workload stdout/stderr (about 110k cycles per byte under QEMU; 112 of 139 Mcyc of cargo-test `write` time). Later `workload-bench` runs capture workload console output in a bounded kernel buffer and print it only for failing samples, with workloads byte-identical. Numbers from before and after that change are not directly comparable; Linux baselines never paid this cost (their stdout goes to a file or pipe).
- [ ] Run matched repeated compile/link/run, Cargo and Jcode benchmarks with identical inputs, toolchains, cache states and timing boundaries, calibrated clocks, sample counts and variability. Measure gVisor/Firecracker separately before claiming ratios.

### Security Model: What Is Ruled Out (and What Remains)

| Layer | Security Bug Classes Covered | Runtime Cost |
| :--- | :--- | :--- |
| **1. Framekernel (`#![forbid(unsafe_code)]`)** | The kernel crate cannot contain unsafe code. Rust memory-safety guarantees remain conditional on sound unsafe HAL/dependency APIs and compiler assumptions. Safe Rust alone does not establish tenant authorization or prevent logic errors and panics. | Compile-time enforcement, runtime checking costs depend on operations |
| **2. Formal Verification (Kani)** | Selected helper properties, bounded allocator executions and production usercopy permission and fault-classification decisions. **Not established:** whole-HAL soundness, complete mapping/usercopy/fault safety or end-to-end multi-tenant isolation. See [P0 scope](docs/P0-VERIFICATION.md). | Offline proof execution, required implementation checks can have runtime cost |
| **3. Hardware Mitigations (Target)** | Core scheduling, `IBPB`/`VERW`, KPTI and IOMMU isolation require implementation and hardware acceptance evidence. Signature recognition or feature detection does not establish active isolation. | Unmeasured on target AWS `.metal` hardware |
| **4. Residual Risks (Out of Scope)** | **Not ruled out by any OS alone**: shared L3/memory-bus/I/O timing noise (covert channels), CPU silicon/microcode/firmware bugs, formal-spec model gaps (mitigated with fuzzing + LTP), and vulnerabilities inside a tenant's own userspace code. | N/A |

Framekernel is built for general-purpose multi-tenant cloud sandboxing, driven by two first-class workloads:

1. **Jcode Serverless Execution Environments**: Ephemeral coding-agent workspaces (`jcode server exec-worker`, `bash`, `git`, `rg`, `python`, `node`, stdio MCPs, shell hooks) with continuous active-CPU accounting, ~0 idle RAM footprint, CoW workspace branching, bounded-latency rollback as a target, and millisecond freeze/thaw (with mandatory CSPRNG re-seeding on fork).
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
- [x] **M1: Memory, Traps & AWS Bare-Metal Boot**
  - [x] UEFI `GetMemoryMap` + `ExitBootServices` + ACPI RSDP handoff (`BootInfo`)
  - [x] x86_64 GDT, TSS (IST1 `#DF` stack), IDT (`#BP`, `#DF`, `#GP`, `#PF`)
  - [x] Physical 4 KiB frame allocator + `#[global_allocator]` kernel heap (`alloc`) + host unit tests
  - [x] ACPI MADT CPU topology discovery + Local APIC periodic timer interrupts
  - [x] 4-level paging (W^X enforced, TLB flush) + rootless UEFI GPT disk image (`scripts/build-uefi-img.sh`)
  - [x] Disposable AWS `.metal` hardware boot test (`c7i.metal-24xl`, serial + NVMe + ENA; x86 `.metal` types are `legacy-bios` only, so this boots the hybrid image via its BIOS path; the UEFI path of the same image is QEMU/OVMF-verified)
  - [x] [Lean BIOS trampoline proof](docs/BIOS-BOOT-PROOF.md): from the linked 32-bit Multiboot2 entry to the 64-bit Rust call, for both bootstrap page sizes, under explicit loader and CPU assumptions.
- [x] **M2: First Linux Userspace** (Ring 3 `iretq`/`sysretq`, `syscall` MSRs, canonical `copy_from_user`/`copy_to_user`, safe ELF64 loader, `write`/`getpid`/`exit_group` running static Linux x86_64 ELF64 in QEMU)
- [x] **M3: Interactive Shell, CoW VFS & NVMe**
  - [x] Safe CAS/CoW VFS with shared-root `snapshot()`/`fork()`, root containment, and delta quotas (`crates/kernel/src/vfs.rs`). `rollback()` restores the root but currently reclaims discarded paths synchronously; see `docs/SERVERLESS-VERIFICATION-TODO.md`.
  - [x] Per-process FD table, pipes (`pipe2`), and Linux syscalls (`openat`, `read`, `write`, `close`, `lseek`, `getcwd`, `chdir`, `mkdirat`, `unlinkat`, `uname`, `brk`, `mmap`/`munmap`, `writev`, `arch_prctl`, `clock_gettime`, `getrandom`)
  - [x] Work-conserving `CoreScheduler` (no cross-tenant SMT invariant) + `cgroup v2` `cpu.stat` active-CPU accounting (`crates/kernel/src/sched.rs`)
  - [x] Hardware `RDRAND`/`RDTSC` entropy + `SandboxRng` with mandatory `reseed_on_fork()` (`crates/kernel/src/rng.rs`)
  - [x] 64-bit PCIe bus enumeration + polling NVMe v1.4.0 Admin/I/O DMA R/W driver verified in QEMU (`crates/hal/src/{pci,nvme}.rs`)
  - [x] Real `rustc`-compiled `x86_64-unknown-linux-musl` ELF64 executing in Ring 3 (`crates/usertest/hello.rs`)
- [x] **M4: Real Linux Tooling & AWS ENA (Core)**
  - [x] Multi-tenant `ProcessTable` (`fork`/`wait4`, PID quotas, `cgroup v2` `cpu.stat` & `cgroup.procs`, `crates/kernel/src/proc.rs`)
  - [x] Host-wide shared read-only CAS page cache with zero-copy `Arc<[u8]>` deduplication (`crates/kernel/src/cas.rs`)
  - [x] Writable shared frames have independent RAM-sized admission metadata. `RK_SHARED_FRAME_PRESSURE=1 scripts/run-qemu-rustc.sh` compares writable alias coherence under a full immutable cache with native Linux.
  - [x] `futex`, `epoll_create1`/`ctl`/`wait`, `newfstatat`, `getdents64`, and `bwrap`-compatible `unshare(CLONE_NEWNS|CLONE_NEWUSER)`
  - [x] AWS ENA PCIe NIC driver implementation (`crates/hal/src/ena.rs`), external DHCP + TCP/HTTP verified on `c7i.metal-24xl` (firmware-unassigned BAR0 assignment, masked MSI-X, HOST_ATTR host info)
- [x] **M5: Multi-Tenant Security, Freeze/Thaw & Formal Verification (Core)**
  - [x] Hardware side-channel mitigations: `IBPB` (`IA32_PRED_CMD`), `VERW` MDS clear, `PCID` detection, and IOMMU `DMAR`/`IVRS` identification (`crates/hal/src/mitigation.rs`)
  - [x] Intel VT-d DMA remapping: DMAR parsing, per-device second-level domains for NVMe/e1000/ENA, fault recording, Kani domain-confinement proofs, QEMU `scripts/run-qemu-iommu.sh` (AWS `.metal` acceptance pending)
  - [x] Same-root live worker restore on fresh, explicitly delegated stdio pipes after original reap ([single-vCPU QEMU acceptance](docs/evidence/external-worker-thaw.md)).
  - [x] Fresh owner boot resumes a sealed worker tree and completes its second RPC on restored **internal** pipes ([local QEMU evidence](docs/evidence/worker-xboot-import.md)).
  - [x] Local QEMU recovered a 1 GiB workspace onto empty replacement media from a pinned local-store base and sealed snapshot. Base retrieval took 0.807 s of 3.045 s total staging. Full-byte verification and restored worker RPC 2 took 3.384 s from receiver userspace readiness. Not a physical host-loss or Nitro result.
  - [x] Portable epoll images preserve empty sets and `EPOLLIN` eventfd watches (optional `EPOLLET` and `EPOLLRDHUP`), including counter values, observed versus pending edges, duplicated descriptors and user data.
  - [x] Portable images roundtrip captured private anonymous Unix pairs, packet boundaries, half-closes, aliases and bounded epoll edge history. Queued rights, named senders and watched external endpoints are not portable. Full worker import is a separate gate.
  - [x] Measure retained live snapshot handles in local QEMU, including physical CoW witnesses, exclusive page-table frames and post-drop reclamation ([scope and results](docs/evidence/retained-handles-qemu.md)).
  - [x] O(1) Snapshot Freeze/Thaw & Fork engine with clock resync and mandatory fork CSPRNG re-seed (`crates/kernel/src/snapshot.rs`)
  - [x] Kani formal verification proof harnesses & property tests for `hal::uaccess` and W^X paging (`crates/hal/src/proofs.rs`)
- [ ] **M6: Production `justrust` & Jcode on AWS `.metal`** (readiness gates for the Jcode sandbox: [docs/JCODE-SANDBOX-READINESS.md](docs/JCODE-SANDBOX-READINESS.md))
  - [x] Disposable AWS Nitro UEFI AMI/EBS Direct boot harness with bounded-TTL auto-termination (`scripts/aws-metal-boot-test.sh`)
  - [x] **Virtualized AWS Nitro boot verified (`c7i.large`, not `.metal`)**: UEFI `ExitBootServices`, 3,963 MiB RAM, ACPI MADT x2APIC (2 CPUs), 39 PCIe devices, real AWS EBS NVMe v1.4.0 DMA R/W (`serial="vol000068116513bcf60"`), per-process isolated PML4 + `clone_user_pml4`, and full `std` Rust + `musl` libc in Ring 3
  - [x] Hybrid BIOS+UEFI boot image for `legacy-bios` `.metal` (`BIOS_LAYOUT=hybrid`, `scripts/run-qemu-hybrid.sh` boots one image under SeaBIOS and OVMF; `BOOT_MODE=hybrid` boots on `c7i.metal-24xl`)
  - [ ] `jr-rustc`/`jcode` A/B benchmarks on `.metal`

---

## License

This version is source-available under the [Business Source License 1.1](LICENSE).
Non-production use, including company evaluation, is free. Personal, noncommercial
production use is also free. For other production use before the change date,
contact the maintainer for a commercial license. Each version switches to the
[MIT License](LICENSE-MIT) four years after its first public distribution under BSL.
Previously published AGPLv3 versions remain available under their original terms.
Third-party components retain their own licenses.
