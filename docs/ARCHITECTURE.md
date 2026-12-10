# Framekernel Architecture

## 1. Purpose and Scope

Framekernel is a **bare-metal, multi-tenant, snapshot-native, Linux-ABI cloud OS** written in Rust using a **framekernel** architecture backed by **formal verification**.

Instead of nesting microVMs (Firecracker / Cloud Hypervisor + `virtio-balloon` + `virtio-pmem`) on top of a host Linux kernel, a single `Framekernel` instance runs directly on **AWS bare-metal x86_64 hosts** (Nitro `.metal` instances such as `c8a.metal-24xl` / `c8i.metal`) and hosts isolated untrusted tenants natively. Local iteration uses QEMU/OVMF. Hardware milestone acceptance requires disposable AWS `.metal` verification and is not implied by existing virtualized Nitro tests.

It is designed for general-purpose multi-tenant cloud sandboxing, starting with two concrete workloads:

1. **Jcode Serverless Execution Environments**: Thousands of mostly-idle coding agent workspaces (`jcode server exec-worker`, `bash`, `git`, `rg`, `python`, `node`, shell hooks, stdio MCP servers). The serverless targets are continuous active-CPU accounting, near-zero idle RAM, cheap CoW workspace branches, bounded foreground rollback, and millisecond freeze/thaw. Current rollback restores the workspace root but synchronously reclaims discarded changes. Object-storage latency and idle RAM still need workload measurements.
2. **`justrust-cloud` Multi-Tenant Build Hosts**: Bursty, syscall- and I/O-heavy Rust compilations (`jr-rustc`, LLVM/Cranelift, `wild`/`mold`, `cargo test`) requiring instant microsecond bursting across all host cores and RAM (zero VM ballooning or vCPU hotplug), a single shared read-only CAS page cache for toolchains and prebuilt `rlib`s, `bwrap`-compatible mount/user namespaces, and `cgroup v2` (`cpu.stat`) telemetry.

### Current Acceptance Boundary (2026-12-01)

P0 memory/privilege isolation remains an open acceptance gate. [P0-VERIFICATION.md](P0-VERIFICATION.md) inventories actual proof scope and the remaining ownership, usercopy/fault, privilege-transition and DMA obligations. Production usercopy permission and exact-instruction fault-classification harnesses, plus real QEMU copy-fault regressions, do not establish whole-copy safety or end-to-end multi-tenant isolation.

This document describes the target architecture, not a claim that all subsystems or production gates have passed. QEMU KVM has verified `rustc --emit=obj` for tiny `no_std` and `std`-using libraries and `cargo --version`. A separate fixture compiles, links and executes a Rust `std` program and checks its result file. The serialized `vfork` subset also passes subprocess stdout capture, but is not a general process scheduler. Guest `cargo build --offline --locked` passes for a two-crate path-dependency workspace with `build.rs`, generated code, linking and exact executable output verification. This does not verify `cargo test`, Jcode, or Linux-relative performance.

Existing AWS `c7i.large` and `c8a.24xlarge` observations are from virtualized Nitro instances, not `.metal`. ENA external TX/RX is verified on `c7i.metal-24xl`: DHCP from the VPC and TCP/HTTP GETs to the instance metadata service over ENA.

Guest cycle counts divided by an assumed 4 GHz are not calibrated time. Host subprocess wall time measures different boundaries and cannot establish a speedup against guest counters. Historical microbenchmarks are narrow internal operations, not full production workloads. Linux, gVisor and Firecracker performance ratios remain unmeasured. See the README acceptance checklist and the pending gates below.

### Explicit Non-Goals

- **Not a nested microVM guest**: We do not target Cloud Hypervisor / Firecracker guest mode (`virtio-balloon`, `virtio-pmem`). QEMU/KVM is used strictly as a local development and automated test harness.
- **Not a desktop OS**: No consumer desktop GPUs, display servers, audio, Bluetooth, Wi-Fi, USB HID, or legacy PC drivers (a clean PCIe/IOMMU path is maintained for bare-metal NVMe, NICs, and optional compute accelerators).
- **Not the Jcode Agent Runtime**: The trusted control plane holding LLM credentials and conversation state stays separate (e.g. Cloudflare Workers / Durable Objects or a dedicated multi-tenant service). `Framekernel` runs only the untrusted execution and build tier, never model credentials.

---

## 2. High-Level System Architecture

```mermaid
graph TD
    subgraph Userspace [Isolated Tenant Sandboxes - Ring 3]
        T1[Tenant A: jcode exec-worker, bash, git, python]
        T2[Tenant B: justrust jr-rustc, mold, cargo test]
        T3[Tenant C: Frozen / Snapshot in CAS]
    end

    subgraph ABI [Linux x86_64 ABI & Control Plane - Safe Rust]
        SYS[Syscall Dispatcher, ELF64 Loader, Signals, epoll, futex]
        CTL[Sandbox Control Plane: spawn, fork, snapshot, freeze, thaw, metrics]
    end

    subgraph Core [Core Framekernel - #!forbid unsafe_code]
        TEN[Tenant Isolation & Quotas: CPU/RAM/Disk/PID limits, Namespaces]
        SCH[Work-Conserving Scheduler + Core Scheduling / No Cross-Tenant SMT]
        MM[Unified Physical Allocator, VMA Tree, CoW, Shared CAS Page Cache]
        VFS[CAS/CoW VFS: Immutable Base Trees + Overlay Deltas + /proc /dev /tmp]
        SNP[Snapshot Engine: O1 VFS Branch + Serializable Process/RAM Freeze/Thaw]
        NET[Network & IPC: Pipes, Unix Sockets, smoltcp TCP/IP, vsock]
    end

    subgraph HAL [crates/hal - Isolated unsafe Boundary]
        ARCH[x86_64 Arch: GDT/IDT/TSS, 4-level Paging + PCID/KPTI, APIC, syscall/sysret, usercopy]
        DRV[Cloud Drivers: COM1 UART, VirtIO-blk/net/vsock/console, future NVMe/ENA]
    end

    T1 -->|Linux x86_64 Syscalls| SYS
    T2 -->|Linux x86_64 Syscalls| SYS
    SYS --> Core
    CTL --> Core
    Core -->|Zero-Cost Static HAL API| HAL
    HAL --> HW[QEMU / KVM / Bare-Metal AWS c8a.metal]
```

---

## 3. Framekernel Safety, Formal Verification, and Zero-Cost HAL Principles

### Defense-in-Depth Security Model
Because `Framekernel` hosts untrusted tenants directly on bare metal without nested VMs, security rests on three layers:
1. **Framekernel Safety Boundary (by construction)**: project-owned unsafe code belongs in `crates/hal` and `crates/boot-uefi`. `crates/kernel` and higher OS crates enforce `#![forbid(unsafe_code)]`. Their Rust memory-safety guarantees depend on sound HAL/dependency APIs and compiler assumptions. The complete trusted computing base includes relevant unsafe dependencies, boot code and toolchain components. This boundary alone does not prove tenant isolation or panic freedom.
2. **Formal Verification (Verus / Kani)**:
   - **HAL / MMU soundness**: Prove page tables never map kernel frames writable into Ring 3, enforce W^X, never alias physical frames across tenants (except read-only CAS/CoW frames), never double-allocate frames, and always enforce canonical user bounds + `#PF` recovery in `uaccess`.
   - **Multi-tenant logic invariants**: Prove VFS path resolution cannot escape a tenant root, syscalls cannot access another tenant's PIDs/FDs/IPC, quotas cannot be bypassed, core scheduling never co-schedules different `TenantId`s on SMT siblings, and every snapshot fork re-seeds the CSPRNG before returning to userspace.
3. **Hardware Side-Channel & DMA Mitigations**: Core scheduling (no cross-tenant SMT), KPTI/PCID address-space isolation, `IBPB`/`VERW` barriers on cross-tenant switches, and strict IOMMU isolation for PCIe/NVMe/NIC devices.

### Zero-Cost Abstraction Rules for `crates/hal`
1. **Static dispatch on hot paths**: Architecture operations (`map_page`, `flush_tlb`, `switch_context`, `copy_from_user`) use compile-time `#[cfg(target_arch = ...)]` modules and generics so LLVM inlines them directly into the caller with zero runtime vtable cost.
2. **Batch and zero-copy interfaces**: Expose range page-table operations, batched TLB shootdowns, huge-page (2 MiB / 1 GiB) mappings, and zero-copy physical frame handles (`FrameRef`) instead of forcing copies or 4 KiB-only loops.
3. **Host-testable core logic**: Pure algorithms (buddy/slab frame allocator math, VMA interval tree, CAS/CoW VFS tree, scheduler policy, ELF parser, snapshot serializer) are structured to support `cargo test` / `justrust test` on the host where possible, complemented by end-to-end QEMU boot tests.

---

## 4. Workspace Layout and Dependency DAG

Target crate layout as milestones land:

```text
rust-kernel/
├── Cargo.toml
├── AGENTS.md
├── README.md
├── docs/
│   └── ARCHITECTURE.md
├── scripts/
│   └── run-qemu.sh          # Build + UEFI/OVMF QEMU runner with deterministic exit codes
└── crates/
    ├── hal/                 # no_std, isolated unsafe: arch (x86_64), traps, MMU, UART, VirtIO
    ├── boot-uefi/           # no_std, x86_64-unknown-uefi entry -> ExitBootServices -> kernel::kmain
    ├── kernel/              # no_std, #![forbid(unsafe_code)]: subsystem wiring & kmain
    │   ├── mm/              # Physical frame allocator, HHDM, VMA tree, CoW, shared page cache
    │   ├── sched/           # Preemptive scheduler, work-conserving bursting, core scheduling
    │   ├── tenant/          # Tenant accounts, quotas, namespaces, telemetry counters
    │   ├── vfs/             # CAS/CoW VFS, mount table, ramfs, procfs, devtmpfs
    │   ├── snapshot/        # O(1) VFS snapshots, process+RAM freeze/thaw serialization
    │   ├── ipc/             # Pipes, signals, futex, eventfd, epoll, Unix sockets
    │   ├── net/             # smoltcp TCP/IP over VirtIO-net + per-tenant egress policy
    │   └── linux_abi/       # ELF64 loader, auxv, x86_64 syscall table, errno
    └── usertest/            # Static Linux x86_64 test binaries embedded/mounted for M2+ verification
```

Dependency direction is strictly acyclic:
`boot-uefi` -> `kernel` -> `hal`.

---

## 5. Subsystem Designs

### 5.1 Boot and HAL (`crates/boot-uefi`, `crates/hal`)
- The legacy BIOS path has a separate [linked trampoline proof](BIOS-BOOT-PROOF.md) for the Multiboot2 `_start32` to `bios_main` handoff. It does not verify GRUB, UEFI, or subsequent Rust initialization.
- **Boot protocol**: x86_64 UEFI (`x86_64-unknown-uefi`) on QEMU/OVMF and bare-metal cloud hosts.
  - Collect UEFI memory map, ACPI RSDP pointer, and optional initramfs/cmdline from the ESP.
  - Call `ExitBootServices`, hand a normalized `BootInfo` (usable physical RAM regions, kernel image range, RSDP) to `kernel::kmain`.
- **CPU and Traps**:
  - Per-CPU GDT + TSS (with dedicated IST stacks for Double Fault, NMI, and Machine Check).
  - IDT covering all CPU exceptions (`#PF`, `#GP`, `#UD`, `#DF`) and APIC/VirtIO IRQs.
  - Local APIC + LAPIC timer (calibrated via ACPI PM timer / TSC / PIT) for preemptive scheduling and monotonic clocks (`CLOCK_MONOTONIC`, `CLOCK_REALTIME`).
  - `syscall`/`sysret` fast path (`IA32_STAR`, `IA32_LSTAR`, `IA32_FMASK`, `IA32_KERNEL_GS_BASE` with `swapgs`).
- **Address Space and Paging**:
  - Higher-Half Direct Map (HHDM) mapping all physical RAM at a fixed high canonical offset (`0xffff_8880_0000_0000`) for O(1) physical-to-virtual translation inside `hal`.
  - Per-process 4-level page tables with **PCID** (Process Context Identifiers) to avoid full TLB flushes on context switch, and **KPTI** (Kernel Page Table Isolation) option for untrusted Ring 3 execution.
- **Safe User Memory Access**:
  - `hal::uaccess::copy_from_user` / `copy_to_user` validate canonical user-half bounds (`addr < USER_MAX`) and register recovery entries in an exception table (`.ex_table`). A `#PF` on an unmapped user pointer jumps to the fixup label and returns `Err(EFAULT)` cleanly without panicking the kernel.
- **Drivers (AWS Bare-Metal First)**:
  - **Target Core Hardware (Acceptance Varies by Device)**: COM1 serial UART (`ttyS0` / EC2 serial console), ACPI/MADT/SMP bring-up, PCIe ECAM enumeration, **NVMe** block driver (used on both QEMU `-device nvme` and AWS Nitro EBS/instance-store NVMe), **AWS ENA** NIC driver, and **IOMMU** (Intel VT-d / AMD-Vi) DMA isolation.
  - **Current network acceptance**: external TCP/HTTP is verified over QEMU e1000 (`run-qemu-net.sh`, DHCP + host HTTP server) and over AWS ENA on `c7i.metal-24xl` (DHCP + IMDS). Internet-routed (non-IMDS) exchange and sustained throughput are not yet measured.
  - **QEMU Dev Harness Only**: Minimal `virtio-net`/`virtio-rng` fallback strictly where QEMU cannot emulate AWS ENA directly.
  - **Snapshot capability ceiling**: At thaw, each tree member starts with the intersection of its template and the current restorer for each Linux capability set. `no_new_privs` stays set if either side set it. A snapshot handle does not undo a post-freeze capability drop.
  - **Execution network namespace**: An independent process root owns a lazy AF_INET loopback stack. Ordinary fork and exec retain it; thaw allocates one fresh namespace per restored tree. Socket descriptors retain their origin namespace through accept, dup and final close. The host NIC, external endpoint allocator and draining connections remain shared. External IPv4 is denied unless the trusted launcher grants the exact protocol, destination address and port. Fork inherits grants. Snapshots never serialize them. This is not a bandwidth quota or authenticated control-plane provisioning.
  - **TCP/IP Stack Decision (`smoltcp`)**: Use `smoltcp` (`no_std`, safe Rust) over `hal::ena` for RFC-compliant TCP/IP, ARP, DHCP, and DNS (1–5 Gbps, sufficient for Jcode Serverless and `justrust-cloud` builds). *Revisit later* if extreme multi-tenant workloads ever require saturating 10–100 Gbps ENA NICs with zero-copy multi-queue RSS/TSO/LRO.

### 5.2 Unified Memory Manager and Shared CAS Page Cache (`mm`)
- **Physical Frame Allocator**:
  - Buddy allocator managing all usable physical 4 KiB frames (supporting 2 MiB huge-page allocations natively) + slab allocator (`linked_list_allocator` / `talc` initially, migrating to per-CPU slab caches) for kernel `alloc` heap.
  - Every allocated frame carries a reference count (`AtomicU32`) and optional owner `TenantId` for instant accounting and Copy-on-Write sharing.
- **Zero-Ballooning Elastic RAM**:
  - All tenants share one unified physical allocator. Idle tenants hold ~0 active execution RAM, and active builds (`rustc`, `mold`) burst instantaneously up to their hard quota / host watermark with microsecond latency.
  - On process exit, every frame returns to the global free pool immediately.
- **Shared Read-Only CAS Page Cache**:
  - Content-addressed read-only files (base Linux rootfs, `jr-rustc`, LLVM libraries, `mold`/`wild`, prebuilt `rlib` crates) are indexed by cryptographic content hash (`[u8; 32]`, BLAKE3/SHA-256).
  - Multiple tenants `mmap`-ing or reading the same binary/library share the exact same physical read-only frames in RAM and L3 cache with zero duplication.
  - Immutable CAS registration is opportunistic. Writable `MAP_SHARED` owners instead use one boot-reserved `u32` per physical frame in the allocator span (4 bytes per 4 KiB). Admission requires a charged frame and no existing owner. Cache pressure cannot force a private substitute or cause a first-write fault. PTE and snapshot aliases use the same locked reference transitions, and last release returns the frame to its charging domain.
  - Writes to a CoW mapping trigger a `#PF` that allocates a private tenant-charged frame and copies the 4 KiB page.
- **Per-Process Virtual Address Space**:
  - VMA tree (`BTreeMap<VAddr, VmArea>`) tracking anonymous mappings, file/CAS-backed mappings, stack growth, `brk` heap, and permissions (`R`/`W`/`X`, `MAP_SHARED` vs `MAP_PRIVATE`).

### 5.3 Multi-Tenant Isolation, Accounting, and Scheduler (`tenant`, `sched`)
- **First-Class `Tenant` Entity & Continuous Active-CPU Accounting**:
  - Every process belongs to exactly one `TenantId` (and optional `SandboxId` / cgroup within a tenant).
  - **Continuous Active-CPU vs. Idle-Wait Telemetry**: Track exact per-workload active CPU execution time (microsecond precision, excluding idle/blocked I/O wait) and resident memory, exposed via **cgroup v2** interfaces (`cpu.stat`, `cpu.weight`, `cgroup.procs`, `cgroup.threads`, `memory.current`, `memory.max`) as well as the control-plane metrics channel. This directly supports Vercel/Cloudflare-style continuous active-CPU billing and `justrust`'s `sched.rs` priority controls.
  - Hard quotas enforced directly at allocation/fork/write time: `max_ram_bytes`, `max_cpu_millis`, `max_pids`, `max_open_fds`, `max_disk_delta_bytes`, and network egress policy.
  - Every tenant/sandbox supports **mount + user namespaces** (`unshare`/`clone` flags needed by `bubblewrap` / `bwrap` for canonical workspace path mounting in `justrust`'s `remote_agent.rs`), plus PID, IPC, and network namespaces.
- **Work-Conserving Scheduler with Instant Bursting**:
  - Per-CPU runqueues with work stealing so a single active build on an otherwise idle 96-core host immediately saturates all cores without any controller poll loop or vCPU hotplug.
  - Under contention, fair-share (deficit/vruntime) scheduling divides cores proportionally by tenant weight/quota.
- **Preemptive Process Scheduler Design (M3 scheduler, in progress 2026-12)**:
  - *Today*: one `CURRENT_PROC`. A `vfork`+`execve` child runs nested inside the parent's syscall (`enter_user_mode` recursion), staged until the parent first blocks (`pending_exec`, 31ff862). In-process threads switch cooperatively through `SyscallAction::SwitchThread`. Nothing is preempted, so two processes cannot make progress through pipes in both directions at the same time.
  - *Task model*: a task is `(pid, tid)` holding its full Ring 3 state: `UserRegs` (GPRs, RIP, RFLAGS, RSP, FS.base), the XSAVE area, and its process's PML4. Processes live in a global `ProcTable` keyed by pid. It holds the VFS view, fds, VMAs, cgroup, parent and children, and replaces `CURRENT_PROC` nesting. `current` is an index into it per CPU.
  - *Continuation-style blocking, single kernel stack per CPU*: the kernel never sleeps mid-syscall. A syscall that must wait (empty pipe read, full pipe write, `wait4`/`waitid` with no zombie, `futex` wait, `poll`/`epoll_wait`/`nanosleep` before the deadline, the `vfork` parent) records a `WaitOn` key, saves the task's regs with RIP rewound to the `syscall` instruction (`rcx -= 2`, `rax = nr`), and yields. On wakeup the task re-issues the syscall and re-evaluates it. Restartable re-issue keeps the HAL free of kernel-thread stacks: the only HAL primitive is "resume user task T" (load CR3, GPRs, FS.base, xstate; `sysretq` or `iretq`).
  - *Stack budget gate*: `scripts/check-stack-frames.py` (run by `run-qemu.sh` on debug and release images) bounds the deepest static call chain from `dispatch_syscall` against one `ENTRY_STACK_BYTES` slice (100 KiB minus 8 KiB slack) and from `ap_entry64` against the 64 KiB AP stack, using PDB frame records plus disassembled direct calls. It hard-fails on overflow and caps `exit_process`/`switch_out_body`/`ap_dispatch` frames. The dev profile builds `kernel` at `opt-level = 1` because opt-0 frames reached 143 KiB (an `RK_FREEZE` #DF). Follow-up: `handle_syscall_inner` alone is a 33.6 KiB opt-0 frame (giant match). Splitting the rare arms out would restore opt-0 headroom. The gate does not follow indirect calls other than the declared syscall/idle-hook handlers, and it cuts recursion edges.
  - *HAL surface (minimal, owned with the ctx-switch/XSAVEC lane)*: (1) `SyscallAction::SwitchTask { regs, pml4 }` on the syscall return path, generalizing `SwitchThread` with a CR3 load. (2) A preemption hook for the LAPIC timer ISR: when it interrupts CPL3, it hands the interrupted `UserRegs` to the kernel `on_tick` and resumes whichever task it returns through `iretq`. All of it is `unsafe` inside `crates/hal` with `// SAFETY:` comments. The kernel stays `forbid(unsafe_code)`.
  - *Run queues and policy*: per-CPU FIFO run queues (CPU 0 first, then APs with work stealing). The time slice is 4 ms on a periodic LAPIC tick. Policy is round-robin first, then vruntime weighted by `cpu.weight` per tenant/cgroup. Core scheduling (below) is applied at pick time. Policy is pure logic in `kernel::sched` and host-tested with `justrust test`.
  - [x] *Detached hook lifetime (QEMU)*: `setpgid(0, 0)` creates a hook group inherited across fork/exec; explicit negative-PGID signals select parked and on-CPU members in the caller's namespace. Workloads run under a reaping session root. A fatal parked exit reparents children just like a normal exit. Verify with `JCODE_SMOKE_DESCENDANTS=1 JCODE_PREBUILT=<worker> scripts/run-qemu-rustc.sh` using a group-cancelling worker.
  - *Wait queues*: `WaitOn::{PipeReadable(id), PipeWritable(id), ChildExit(pid), VforkDone(pid), Futex(pml4, uaddr), Deadline(ns), Poll(set, deadline)}`. Pipe write/close, process exit/exec, `futex_wake` and the tick (deadlines) move matching tasks to the run queue. When no task is runnable, the CPU idles with `sti; hlt`, and that time is not charged.
  - *fork/vfork*: `fork` clones the address space CoW and enqueues the child. A `vfork` parent blocks on `VforkDone(child)` until the child's `execve` or `_exit`, which subsumes and removes `pending_exec`/run-on-block staging.
  - *Accounting*: at every switch and tick, the TSC delta since the task was dispatched is charged to the task, its process and its cgroup (`cpu.stat usage_usec/user_usec`). Blocked and idle time are never charged.
  - *Acceptance*: bidirectional pipe ping-pong between two processes, a CPU hog that does not starve an interactive process (bounded latency), a futex wake across threads, 40-concurrency, and the rustc/cargo/Jcode QEMU suites green with no `run-qemu` wall-time regression.
- **Side-Channel Mitigation (Core Scheduling)**:
  - Physical cores with SMT siblings are grouped as sibling pairs.
  - The scheduler never runs tasks from two different `TenantId`s simultaneously on sibling hyperthreads of the same physical core (either co-schedules same-tenant threads or idles the sibling thread).
  - L1D/branch-predictor barriers (`IBPB` / `VERW` where supported) on cross-tenant context switches.

### 5.4 CAS/CoW VFS and Snapshot Engine (`vfs`, `snapshot`)
- **Content-Addressed CoW Filesystem by Construction**:
  - Filesystems are persistent immutable Merkle trees (`TreeNode` / `BlobHash`) combined with a lightweight mutable per-sandbox overlay (`OverlayDelta` in RAM/NVMe).
  - Mounting a 10 GB repo or toolchain image takes <1 ms: only the root tree hash is attached; file blocks are faulted on-demand from the local CAS cache or host/object-store block provider.
  - **O(1) Snapshot / Fork / Rollback**: Creating a checkpoint or branching 5 parallel agent workspaces freezes the current overlay into an immutable layer and starts a new empty overlay on top. No data is copied.
- **Linux Pseudo-Filesystems**:
  - `devtmpfs`: `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random`, `/dev/tty`, `/dev/pts/*`.
  - `procfs`: `/proc/self/exe`, `/proc/self/maps`, `/proc/self/fd/*`, `/proc/self/stat`, `/proc/<pid>/stat`, `/proc/stat`, `/proc/cpuinfo`, `/proc/meminfo` (scoped to tenant quotas and matching `justrust`'s `procfs.rs` readers).
  - `cgroup2` (`cgroupfs`): `/sys/fs/cgroup` exposing `cpu.stat`, `cpu.weight`, `cgroup.procs`, `cgroup.threads`, `memory.current`, `memory.max` for active-CPU accounting and `justrust` scheduling.
  - `tmpfs`: tenant-charged ephemeral scratch storage (`/tmp`).
- **Unified Freeze / Thaw and Snapshot Fork Correctness (`snapshot`)**:
  - Because every sandbox's state lives in well-defined safe Rust structs (VMA list + dirty anonymous pages + register context + open FD table + VFS overlay delta), a paused sandbox can be serialized to a single snapshot blob in S3/R2 and thawed on any host in milliseconds (supporting both VM-level Cloud Hypervisor snapshots and kernel-level sandbox snapshots).
  - **Snapshot/Fork Correctness Invariants**:
    1. **Clocks & Timers**: Monotonic/realtime clocks resync cleanly against host/wall clock on resume without timer storms or backward jumps.
    2. **Device Quiescing**: All VirtIO queues (`blk`, `net`, `vsock`, `balloon`) drain/quiesce before freeze and reinitialize cleanly on restore.
    3. **Mandatory RNG Re-Seeding on Fork**: Every snapshot restore/fork MUST re-seed the kernel CSPRNG from `virtio-rng` / hardware `RDRAND`/`RDSEED` before returning to userspace so forked parallel agent sandboxes never share identical TLS nonces, UUIDs, or temp filenames.
  - [x] A separate live worker thaw ioctl lets the snapshot owner bind two post-freeze pipe descriptors to a singleton child’s stdin/stdout. Ordinary THAW does not reconnect external endpoints. See [scope and QEMU acceptance](evidence/external-worker-thaw.md).
  - [x] A fresh owner boot imports a warmed controller/worker tree against its unchanged source base and resumes RPC 2 on restored internal pipes. This [local QEMU fixture](evidence/worker-xboot-import.md) does not reconnect an external client or establish bare-metal recovery.
  - [x] Local QEMU recovered a 1 GiB workspace onto empty replacement media from a pinned local-store base and sealed snapshot. Base retrieval took 0.807 s of 3.045 s total staging. Full-byte verification and restored worker RPC 2 took 3.384 s from receiver userspace readiness. Not a physical host-loss or Nitro result.
  - Network sockets and transient external pipes are either quiesced or cleanly invalidated (`EPIPE`/`ECONNRESET`) per policy on thaw.
  - **Live freeze/thaw/fork design (in-kernel, single host; serialization to S3/R2 is a later layer)**:
    - *Unit*: a `LiveSnapshot` of one tenant process tree, taken at a syscall boundary so every task is in a known state (user regs saved, no kernel stack to capture). Phase 1 covers a single-threaded process; phase 2 the whole tree (threads, parked/blocked tasks, intra-tree pipes); phase 3 serialization.
    - *Known semantic: a live snapshot pins the frozen tree's fd ends.* The frozen fd table holds references to the original tree's pipes, as a forked child would. While the snapshot is live, closing a worker's stdin in the original does not deliver EOF (nor does the worker's exit EOF its stdout reader). `DROP` releases them. Controllers must stop live workers explicitly (a quit request or a signal), not by stdin EOF. `scripts/run-qemu-worker-lifecycle.sh` asserts both the quit path and EOF right after `DROP`.
    - *DROP reclaims the frozen layer.* `FREEZE` seals the live overlay into an immutable VFS layer that the namespace keeps stacking on, so a dropped snapshot's layer would otherwise pin every file deleted or overwritten since (and the shared read-only cache pages mapping them) forever. `drop_snapshot` calls `VfsState::compact`, which folds base layers held by nothing else back into the overlay (newest first, stopping at the first shared layer). The merged view, delta charges and inode numbers stay unchanged, and a whiteout is kept only while an older layer still has its path. A layer pinned only by the `/proc/self/vfs_diff` baseline (a rollback target that has since been dropped) also folds: the baseline moves to its parent, and the baseline entries of the paths it touched are kept as `Arc` clones in `diff_folded`, so the reported diff is identical. Cost (K-b3): O(entries of the folded layers + overlay entries) map operations, independent of file bytes and of untouched files (`compact_work_independent_of_bytes_and_untouched_files`). Twin-state fuzz: `compact_after_drop_preserves_view_and_frees_deleted_files`. `scripts/run-qemu-worker-lifecycle.sh` gates it end to end (gate `run-qemu-worker-lifecycle`): after `echo 3 > /proc/sys/vm/drop_caches`, which drops dead shared read-only cache entries, MemFree must stay flat across 4 freeze/thaw/rollback/drop rounds with zero stray zombies. QEMU mutants: no sweep, no compact on DROP, and no baseline fold each fail it.
    - *Captured state*, all safe Rust plus HAL handles: `UserRegs` + XSAVE area, a CoW clone of the user PML4 (`paging::clone_user_pml4`: PTE copy, frames shared read-only and broken on write, so capture is O(mapped pages) with zero data copy), the VMA list, brk/mmap cursors, rlimits, signal dispositions/mask, cwd/exe, a `CowVfs` fork (O(1) overlay freeze), the FD table (VFS files by path+offset; pipe/socket endpoints outside the tree become `EPIPE`/`ECONNRESET` on thaw), and the clock watermark `frozen_mono_ns`.
    - *Thaw/fork*: builds a fresh `ProcessContext` with a new pid (child of the thawing caller, so `wait4` reaps it), a second CoW clone of the snapshot PML4 (the snapshot stays reusable for N forks), re-seeds the CSPRNG before the first return to Ring 3, and enqueues it on the scheduler resuming at the captured syscall return. A snapshot owns its PML4 and is destroyed explicitly (frames are refcounted, so dropping it frees only unshared frames).
    - *Clocks*: `CLOCK_MONOTONIC` never goes backward. Per Linux suspend semantics the frozen interval is excluded from MONOTONIC and included in `BOOTTIME`/`REALTIME`, via a per-tenant `mono_offset_ns` published in a per-tenant vvar page (the vDSO reads `base_ns - mono_offset`). Thaw calls `linux_abi::seed_realtime` so REALTIME is resynced from the RTC/host before any task runs.
    - *Control interface*: control-plane only, not a new syscall. Phase 1 uses `ioctl`s on a privileged pseudo-file `/proc/rk/snapshot`: `FREEZE` returns a snapshot id to the caller and 0 in thawed clones (fork-style), `THAW(id)` returns the clone's pid, `ROLLBACK(id)` resets the session file namespace (shared by all tasks in a session, so file rollback is per session rather than per clone), and `DROP(id)` frees it. Tenants never see it once the control plane moves to the host vsock channel.
    - *Acceptance*: usertest `snapshot_accept` freezes, mutates memory and files, then thaws twice. Each clone must see pre-mutation memory (and pre-mutation files after `ROLLBACK`), get distinct `getrandom` output, observe non-decreasing MONOTONIC, and exit with a code the parent reaps. `[acct]` timings for freeze and thaw are reported on the cloud runner.
  - **Retained handle measurement**: [local QEMU evidence](evidence/retained-handles-qemu.md) separates witnessed private payload, exclusive frozen user page-table frames, shared CAS, unclassified frames and kernel heap for 0 to 16 handles of one process. This is not an independent-tenant density result.
  - **Runtime handle scope**: each adopted scheduler root owns its live snapshot table, handle and thaw-namespace counters, and timing statistics. Root drain retires only that table. Portable images still authenticate the launch principal rather than an ephemeral root or PID. Concurrent root admission remains disabled.
  - Portable epoll records refer to both the target fd slot and the image eventfd object. Import checks that they agree in each member before publishing the snapshot. Readable eventfd interests preserve the counter, reported input bit, and last sampled count independently. The optional RDHUP bit is inert for eventfds and is retained exactly. Version-zero records remain restricted to quiescent watches. Version two can also identify either endpoint of an anonymous private Unix pair. The pair record retains two bounded packet queues, shared half-close flags, per-description nonblocking flags and socket type. Both endpoints must occur in restored FD tables. Source capture checks that description owners are accounted for by captured slots and their live originals. Export refuses queued rights, named senders, unsupported interests and stale watch/slot bindings.
  - **Status**: phase 1 landed (`linux_abi/tasks/live_snapshot.rs`, usertest `snapshot_accept` in `syscall_accept.c`; cloud QEMU: freeze 0.50 ms, thaw 1.30 ms). Thawed clones get a timens-style `mono_lag` (frozen interval excluded from MONOTONIC, included in BOOTTIME) and a lagged `[vvar]` page whose `mono_syscall` word sends their vDSO MONOTONIC reads to the syscall. Phase 2 landed: per-clone CoW filesystem namespaces, intra-tree pipes/socketpairs/epoll/eventfds copied (external ends cut to `EPIPE`/EOF/`ECONNRESET`), all threads (futex-parked included), a per-clone pid namespace (`vpid`: frozen pids/tids, globally unique real pids), and `FREEZE_TREE` process trees (blocked syscalls re-issue on thaw, zombies stay waitable, wait/kill/`COLLECT` translate frozen pids); usertests `snapshot_threads_accept`, `snapshot_tree_accept`. Thaw is ~0.39 ms on cloud QEMU, 77% of it the PML4 clone (a live thaw no longer reads the RTC). Phase 3 (serialization): `RK_SNAP_EXPORT`/`RK_SNAP_IMPORT` move a frozen tree (pages, threads, FD tables, shared pipes/eventfds, zombies) as an HMAC-sealed image that IMPORT fully re-validates; images carry the frozen MONOTONIC view, and IMPORT re-bases `mono_lag` on the importing boot's clock and resyncs REALTIME, so they restore across boots (`scripts/run-qemu-xboot.sh`).
  - **Known gaps (files)**: the S3/R2 incremental VFS delta (`snapshot::export_incremental_delta`) exports every hard-link name as its own `FileModified`, so applying it yields independent copies (content correct, link sharing and `st_nlink` lost; fix: a `Linked { to }` change kind). In-host freeze/thaw keeps links (the link table is part of `VfsSnapshot`). Unlinked-but-open files: see `docs/design/open-file-identity.md` section 6.
  - **Sealing keys**: images seal under `HMAC(host_key, "rk-snap-tenant" || tenant_id)`. The host key comes from the UEFI variable `RkSnapKey` (vendor GUID `5a1d0c3e-7b2f-4e8a-9c61-2f4b8d0e7a13`, 32 bytes). It is read before `ExitBootServices`, accepted only with `BOOTSERVICE_ACCESS` and without `RUNTIME_ACCESS` (so it is gone from firmware after handoff), copied into kernel-only memory (`hal::boot::host_key`, taken once and zeroized), and the loader buffers are wiped. No efivars-like interface exists. The kernel currently supplies one bootstrap tenant ID for the firmware-key path; it does not yet obtain a distinct principal for each worker. This supports the single-tenant cross-boot fixture, not portable import between mutually untrusted tenants. Without the variable (or if it is refused), each boot uses a random key and images cannot leave that boot.
  - **Open (control plane)**: AWS AMI `uefi-data` would bake `RkSnapKey` into the image and every instance launched from it. Production must deliver the host key per launch (e.g. a per-instance secret fetched by the loader) instead; until then the variable is only for test images.

### 5.5 Linux x86_64 ABI Layer (`linux_abi`)
- **Executable Loading**:
  - ELF64 static binaries first (M2), then PIE and dynamic binaries (`PT_INTERP` -> `ld-musl-x86_64.so.1` and `ld-linux-x86-64.so.2`) with compliant initial user stack (`argc`, `argv`, `envp`, `auxv` including `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_ENTRY`, `AT_RANDOM`).
- **Syscall Coverage Strategy**:
  - Implement Linux x86_64 syscall numbers and `errno` semantics strictly on-demand against real workloads and **LTP (Linux Test Project)**.
  - Tier 1 (M2): `read`, `write`, `writev`, `exit`, `exit_group`, `arch_prctl`, `set_tid_address`, `brk`, `mmap`, `munmap`, `mprotect`, `clock_gettime`, `getpid`, `uname`.
  - Tier 2 (M3, BusyBox shell): `openat`, `close`, `fstat`, `newfstatat`, `lseek`, `pread64`, `pwrite64`, `getdents64`, `getcwd`, `chdir`, `mkdirat`, `unlinkat`, `renameat2`, `readlinkat`, `statx`, `dup`/`dup2`/`dup3`, `fcntl`, `ioctl` (termios/tty), `pipe2`, `clone`, `vfork`, `execve`, `wait4`, `kill`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `getuid`/`geteuid`/`getgid`/`getegid`.
  - Tier 3 (M4, real tools & `rustc`/`jcode exec-worker`): `clone3`, `unshare`, `mount`/`umount2`/`pivot_root` (mount + user namespaces for `bwrap`-style canonical workspace paths), `futex`, `epoll_create1`, `epoll_ctl`, `epoll_wait`/`epoll_pwait`, `poll`/`ppoll`, `eventfd2`, `socket`, `socketpair`, `bind`, `listen`, `accept4`, `connect`, `sendto`, `recvfrom`, `setsockopt`, `getsockopt`, `shutdown`, `getrandom`, `prlimit64`, `sched_getaffinity`, `statfs`, `flock`, `fsync`, `ftruncate`, `symlinkat`, `linkat`, `chmod`/`fchmodat`.
  - **Performance Priority**: Keep syscall dispatch (`syscall`/`sysret`) and VFS/page-cache hot paths fast and zero-copy to avoid gVisor's syscall/I/O overhead on `rustc`/`cargo`/linker workloads.

### 5.6 Control Plane & Telemetry Interface
- Communication between the host/fleet orchestrator and `Framekernel` runs over `virtio-vsock` (in KVM/QEMU) or a dedicated management interface (on bare metal):
  - `SandboxCreate(tenant_id, root_tree_hash, quotas)`
  - `SandboxFork(parent_sandbox_id)` -> O(1) CoW branch
  - `SandboxExec(sandbox_id, argv, env, stdio_stream)` -> drives `jcode server exec-worker` or `jr-cargo`
  - `SandboxFreeze(sandbox_id)` / `SandboxThaw(snapshot_id)`
  - `HostMetrics()` -> exact per-host and per-tenant CPU, RAM, page-cache hit rate, and queue wait telemetry.

---

## 6. Milestone Roadmap & Verification Gates

The following are required acceptance gates, not a record that they have all passed. Hardware gates require **real disposable AWS bare-metal instances** (UEFI EBS/AMI boot, EC2 serial verification and strict auto-termination). Virtualized Nitro observations do not satisfy `.metal` gates:

| Milestone | Scope | Acceptance Gate |
| :--- | :--- | :--- |
| **M0: Boot & Serial** (Done) | UEFI boot, `hal` COM1 UART, `#![forbid(unsafe_code)]` `kernel`, QEMU debug exit | `./scripts/run-qemu.sh` prints boot banner and exits 0 |
| **M1: Memory, Traps & AWS Bare-Metal Boot** | UEFI memory map + `ExitBootServices`, GDT/TSS/IDT, HHDM paging, buddy frame allocator, kernel heap, LAPIC timer, ACPI/SMP discovery | QEMU test allocates/frees frames & heap, catches `#PF`, ticks LAPIC timer; **AWS `.metal` boot harness** boots UEFI image and logs verified memory map + CPU topology over EC2 serial console |
| **M2: First Linux Userspace** | Ring 3 `iretq`/`sysret`, `syscall` entry, `copy_from_user`/`copy_to_user`, ELF64 loader, Tier 1 syscalls | Unmodified static Linux x86_64 C/Rust "Hello World" binary runs in Ring 3, prints via `write(1, ...)`, and exits 0 (QEMU + AWS `.metal`) |
| **M3: Interactive Shell & CoW VFS** | Preemptive SMP scheduler, `clone`/`execve`/`wait4`, pipes, signals, CAS/CoW VFS + `/dev` + `/proc`, NVMe driver | Static BusyBox runs `sh -c 'ls | grep ...'`, CoW fork/rollback & NVMe R/W tests pass on QEMU and AWS `.metal` |
| **M4: Real Linux Tooling & AWS ENA** | Dynamic ELF (`ld-musl`/`ld-linux`), `mmap` CoW, `futex`, `epoll`, mount/user namespaces (`bwrap`), `cgroup2` (`cpu.stat`), **AWS ENA NIC** + `smoltcp` (VirtIO-net in QEMU) | Unmodified `git`, `rg`, `python3`, `jcode server exec-worker`, and targeted LTP syscall suites pass; real TCP/HTTPS verified over AWS ENA on `.metal` |
| **M5: Multi-Tenant, Verification & Freeze/Thaw** | Multi-tenant quotas, core scheduling (no cross-tenant SMT), KPTI + `IBPB`/`VERW`, IOMMU isolation, shared CAS page cache, freeze/thaw with RNG re-seed on fork, Kani/Verus proofs | Cross-tenant isolation & formal proof suite pass, 2+ tenants share read-only toolchain frames with zero duplication, freeze/thaw resumes live shell with unique RNG & clean clocks |
| **M6: Production `justrust` & Jcode on AWS `.metal`** | Run `jr-rustc` + `jr-cargo` + `mold` and `jcode server exec-worker` multi-tenant workloads on AWS `c8a.metal-24xl` | Real Rust crate compiles and passes `cargo test` on AWS bare metal inside isolated tenant sandboxes with instant 96-core bursting and `cgroup2` telemetry |

### Pending Production Acceptance Checklist

- [x] QEMU KVM object generation for tiny `no_std` and `std` libraries via `rustc --emit=obj`.
- [x] QEMU KVM `cargo --version`.
- [x] Guest compile-link-run with verified output and exit status.
- [x] Offline Cargo build and test with vendored dependencies, including compiling and executing a build script and consuming its generated output.
- [x] Local QEMU/KVM guest build and execution of the pinned Jcode worker, including required tools, concurrent reads, strict hook cancellation, peer isolation and both teardown rounds ([receipt](traces/source-worker-hook-reaping.md)). Not an AWS `.metal` service benchmark.
- [x] Serialized `vfork` subprocess/exec/wait acceptance (`/bin/vfork_accept` in the QEMU compiler workload boot). Signal support is limited to default-action self-termination via `kill`/`tgkill`.
- [ ] General process scheduling and concurrency.
- [x] ENA external packet transmission and external HTTP/TCP (DHCP, DNS + internet HTTP GET of checkip.amazonaws.com on `c7i.metal-24xl`).
- [x] Narrow P0 software invariants: production usercopy span/permission/fault classification, ordinary 4K leaf admission/encoding, and private context layout/stack preparation. See [exact scopes and exclusions](P0-VERIFICATION.md).
- [ ] Complete the [P0 ownership and isolation obligations](P0-VERIFICATION.md). Current usercopy, mapping-admission, context-preparation and bounded allocator proofs do not establish end-to-end isolation.

  **P0 decision (2026-12-03): NOT CLOSED.** Evidence and per-proof scope are in [P0-VERIFICATION.md](P0-VERIFICATION.md#p0-decision-2026-12-03).
  - *Done (Kani, mutation-checked where noted):*
    - usercopy span, permission and fault classification;
    - 4K leaf admission and encoding, plus user root kernel-half supervisor-only (fixed a real USER-bit leak, 64867e6);
    - context and stack preparation, and sysret planning;
    - allocator reclamation, DMA pins never reissued, and the frame ledger is exclusive and sorted;
    - IOMMU fail-closed, VT-d and AMD-Vi map/translate (including the DMAR scope parser);
    - NVMe doorbell and PRP plan confined to bounce frames (a89db26);
    - ENA control-plane capabilities;
    - XCR0 plan;
    - UEFI high-half relocation;
    - the E1000 driver is limited to hypervisors (dbb0924).

    Coverage: 19/25 unsafe modules have harnesses, and the other 6 are on the trusted-code ledger.
  - *Missing (blockers):*
    1. Three harnesses still have no result: they run out of memory on both the laptop and hosted (`iommu::prove_device_mapping_confined_to_domain`, `iommu::prove_unmap_revokes_device_access`, `dmar::prove_dmar_parser_panic_free_and_bounded`). They are waiting for the 64 GiB EC2 runner.
    2. Frame conservation for `move_range` (waiting for humpback's `walk::move_page_in`).
    3. Allocator proofs need extending for the free-stack overflow fix (humpback, in progress).
    4. Rerun the uaccess, privilege, sysret and fork_tree harnesses after 4f54950, b0291cf and 9f5d442. Also cover the newer asm: SwitchTask, `iret_resume`/timer ISR, sigframe xstate, lazy XSAVE, and SMP INIT/SIPI.
    5. The metal scripts do not set `RK_REQUIRE_IOMMU=1`, so a host without a DMAR table runs without the IOMMU (fail-open).
    6. TLB shootdown and concurrent frame reuse are proved only under a 3-CPU model bound.
  - *Trust assumptions (justified, not proved):*
    - the syscall, XSAVE/XRSTOR and iret entry/exit asm;
    - fixed-port lib asm;
    - linear `PhysFrame` ownership, enforced by the Rust type system rather than proved;
    - the compiler, Kani/CBMC and hardware models listed in P0-VERIFICATION.
- [ ] Disposable AWS `.metal` acceptance of these workloads with bounded-TTL cleanup.
- [ ] Matched repeated benchmarks with identical inputs, toolchains, hardware, cache state and timing boundaries, calibrated elapsed clocks, sample counts and variability. No speedup claim until these gates pass. gVisor/Firecracker comparisons require their own matched measurements.
