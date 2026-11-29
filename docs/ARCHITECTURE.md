# rust-kernel Architecture

## 1. Purpose and Scope

`rust-kernel` is a **snapshot-native, Linux-ABI sandbox OS** written in Rust using a **framekernel** architecture, targeting two concrete cloud compute workloads:

1. **Jcode Serverless Execution Environments**: Thousands of mostly-idle coding agent workspaces (`jcode server exec-worker`, `bash`, `git`, `rg`, `python`, `node`, shell hooks, stdio MCP servers). AI agents spend most of their lifetime blocked waiting on LLM streams, so the central economic tension is **continuous active-CPU accounting** vs. **binary wall-clock RAM**. `rust-kernel` solves this with aggressive idle page reclamation, O(1) Copy-on-Write workspace branching/rollback (Morph-style parallel agent trajectories), and millisecond pause/resume snapshots.
2. **`justrust-cloud` Multi-Tenant Build Hosts**: Bursty, syscall- and I/O-heavy Rust compilations (`jr-rustc`, LLVM/Cranelift, `wild`/`mold`, `cargo test`) running today on **Cloud Hypervisor v54.1 (KVM)** with 96-vCPU slots, `virtio-balloon` + free page reporting, and `virtio-pmem` / DAX shared read-only toolchains.

### Dual Deployment Modes (Same Core Kernel)

1. **Mode A: Cloud Hypervisor KVM Guest Kernel (Primary Production Path)**
   - Boots directly inside **Cloud Hypervisor (KVM)** (PVH / UEFI) with Firecracker-class boot latency (~100 ms) and tiny resident kernel footprint.
   - Preserves hardware KVM isolation (eliminating cross-tenant CPU side-channels) while matching gVisor's elastic RAM oversubscription via first-class **`virtio-balloon` + free page reporting** and zero-copy shared toolchains via **`virtio-pmem` / DAX**.
   - Avoids gVisor's syscall and I/O bottleneck for `rustc`/`cargo`/linker workloads.
2. **Mode B: Direct Bare-Metal Multi-Tenant Host Kernel (Long-Term Density Path)**
   - Runs the same framekernel directly on bare-metal cloud hosts (`c8a.metal`, NVMe + ENA) with unified physical memory allocation, core scheduling (no cross-tenant SMT), and native CAS/CoW VFS across tenants without nested VM overhead.

### Explicit Non-Goals

- **Not a desktop OS**: No consumer desktop GPUs, display servers, audio, Bluetooth, Wi-Fi, USB HID, or legacy PC drivers (a clean PCIe path is still maintained so Cloud Hypervisor VFIO GPU passthrough remains viable for compute workloads).
- **Not the Jcode Agent Runtime**: The trusted control plane holding LLM credentials and conversation state stays separate (e.g. Cloudflare Workers / Durable Objects or a dedicated multi-tenant service). `rust-kernel` runs only the untrusted execution and build tier, never model credentials.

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

## 3. Framekernel Safety and Zero-Cost HAL Principles

### Safety Boundary
- **`crates/hal`** and **`crates/boot-uefi`** contain the entire trusted computing base (TCB) of `unsafe` code: inline assembly, port I/O, MMIO, DMA rings, page table mutations, trap entry/exit, context switching, and exception-table user memory copies.
- **`crates/kernel`** and all higher subsystem crates enforce `#![forbid(unsafe_code)]`. All memory safety, concurrency, VFS, scheduler, snapshot, and Linux ABI logic is written in 100% safe Rust.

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
- **Drivers**:
  - Phase 1 (Cloud Hypervisor / QEMU KVM, primary contract): COM1 serial UART, PCIe ECAM enumeration (keeping future VFIO GPU passthrough viable), VirtIO modern (`virtio-balloon` with **free page reporting** + aggressive idle reclamation, `virtio-pmem` / **DAX** zero-copy shared read-only root/toolchains, `virtio-blk`, `virtio-net`, `virtio-vsock`, `virtio-console`, `virtio-rng`).
  - Phase 2 (Bare-Metal AWS `c8a.metal`): NVMe block driver, AWS ENA NIC driver.

### 5.2 Unified Memory Manager, Elastic Reclamation, and Shared Page Cache (`mm`)
- **Physical Frame Allocator**:
  - Buddy allocator managing all usable physical 4 KiB frames (supporting 2 MiB huge-page allocations natively) + slab allocator (`linked_list_allocator` / `talc` initially, migrating to per-CPU slab caches) for kernel `alloc` heap.
  - Every allocated frame carries a reference count (`AtomicU32`) and optional owner `TenantId` for instant accounting and Copy-on-Write sharing.
- **Elastic RAM Reclamation (Mode A `virtio-balloon` + Mode B Unified Allocator)**:
  - In **Mode A (Cloud Hypervisor KVM)**: Free frames are actively reported back to the host via **`virtio-balloon` free page reporting** and aggressive idle page reclamation so awake-but-idle AI agent sandboxes do not pin host RAM. Supports Cloud Hypervisor memory hotplug/resize cleanly.
  - In **Mode B (Bare-Metal Multi-Tenant)**: All tenants share one physical allocator, idle tenants hold 0 active execution RAM, and active builds burst instantaneously up to host watermarks.
- **Shared Read-Only Page Cache & `virtio-pmem` / DAX**:
  - Supports zero-copy **`virtio-pmem` / DAX** mappings for read-only shared compiler toolchains (`jr-rustc`, LLVM, `mold`/`wild`, base rootfs) provided by the Cloud Hypervisor host without copying pages into guest RAM.
  - For CAS-backed files, read-only frames are indexed by cryptographic content hash (`[u8; 32]`, BLAKE3/SHA-256) so multiple processes/tenants share physical frames in RAM and L3 cache.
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
  - Network sockets and transient external pipes are either quiesced or cleanly invalidated (`EPIPE`/`ECONNRESET`) per policy on thaw.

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
- Communication between the host/fleet orchestrator and `rust-kernel` runs over `virtio-vsock` (in KVM/QEMU) or a dedicated management interface (on bare metal):
  - `SandboxCreate(tenant_id, root_tree_hash, quotas)`
  - `SandboxFork(parent_sandbox_id)` -> O(1) CoW branch
  - `SandboxExec(sandbox_id, argv, env, stdio_stream)` -> drives `jcode server exec-worker` or `jr-cargo`
  - `SandboxFreeze(sandbox_id)` / `SandboxThaw(snapshot_id)`
  - `HostMetrics()` -> exact per-host and per-tenant CPU, RAM, page-cache hit rate, and queue wait telemetry.

---

## 6. Milestone Roadmap & Verification Gates

Every milestone has a concrete, automated acceptance gate run via QEMU (and host unit tests):

| Milestone | Scope | Acceptance Gate |
| :--- | :--- | :--- |
| **M0: Boot & Serial** (Done) | UEFI boot, `hal` COM1 UART, `#![forbid(unsafe_code)]` `kernel`, QEMU debug exit | `./scripts/run-qemu.sh` prints boot banner and exits 0 |
| **M1: Memory & Traps** | UEFI memory map + `ExitBootServices`, GDT/TSS/IDT, HHDM paging, buddy frame allocator, kernel heap, LAPIC timer | QEMU test allocates/frees frames & heap `Vec`/`Box`, catches controlled `#PF`, receives timer ticks, exits 0 |
| **M2: First Linux Userspace** | Ring 3 `iretq`/`sysret`, `syscall` entry, `copy_from_user`/`copy_to_user`, ELF64 loader, Tier 1 syscalls | Unmodified static Linux x86_64 C/Rust "Hello World" binary runs in Ring 3, prints via `write(1, ...)`, and exits 0 |
| **M3: Interactive Shell & CoW VFS** | Preemptive scheduler, `clone`/`execve`/`wait4`, pipes, signals, CAS/CoW VFS + `/dev` + `/proc` | Static BusyBox runs `sh -c 'ls | grep ...'`, CoW fork/rollback test passes in QEMU |
| **M4: Real Linux Tooling** | Dynamic ELF (`ld-musl`/`ld-linux`), `mmap` CoW, `futex`, `epoll`, mount/user namespaces (`bwrap`), `cgroup2` (`cpu.stat`), VirtIO-blk/net/vsock/rng, `smoltcp` | Unmodified `git`, `rg`, `python3`, `jcode server exec-worker`, and targeted LTP syscall suites pass |
| **M5: Cloud Hypervisor Elastic & Snapshots** | Cloud Hypervisor direct boot (~100 ms), `virtio-balloon` free page reporting, `virtio-pmem`/DAX shared root/toolchain, quiesce/freeze/thaw with RNG re-seed on fork, continuous active-CPU accounting | Boots in Cloud Hypervisor, reports idle pages via balloon, mounts DAX shared root, forks snapshot with unique RNG & clean clocks |
| **M6: `justrust` Production & Bare-Metal** | Run `jr-rustc` + `jr-cargo` + `mold` workloads in Cloud Hypervisor; Mode B bare-metal core scheduling (no cross-tenant SMT) + NVMe/ENA drivers for AWS `c8a.metal` | Real Rust crate compiles and passes `cargo test` inside isolated sandbox with elastic CPU/RAM sharing and `justrust` `bwrap`/`cgroup2` telemetry |
