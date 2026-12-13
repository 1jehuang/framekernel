#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod arena;
pub mod bench;
pub mod caps;
pub mod cas;
pub mod cas_acl;
pub mod cas_admit;
pub mod cgroup_members;
pub mod clock;
pub(crate) mod clock_resync;
pub mod control_plane;
pub mod cpu_acct;
mod elf;
mod elf_check;
pub mod filedata;
pub mod freeze_gate;
pub mod futex;
pub(crate) mod image_parse;
pub mod inet;
pub mod lazyfs;
pub mod lease_handshake;
/// Atomics of model-checked pure modules (`lease_handshake`): `core` here;
/// `crates/modelcheck` path-includes the same files against Shuttle's.
mod sync {
    pub use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    macro_rules! shim_const_fn {
        ($(#[$m:meta])* $v:vis fn $($rest:tt)*) => { $(#[$m])* $v const fn $($rest)* };
    }
    pub(crate) use shim_const_fn;
}
pub mod link_charge;
mod linux_abi;
pub mod mount_path;
pub mod mounts;
pub mod net;
pub mod overlay_move;
pub mod overlay_step;
pub mod ownership;
pub mod pathwalk;
pub mod pid_space;
pub mod tenant_roots;
pub mod proc;
pub mod proc_target;
pub mod procmaps;
pub mod procview;
pub mod procview_step;
pub mod proofs;
pub mod quota;
pub mod quota_step;
pub(crate) mod reach;
pub(crate) mod pids_flow;
pub mod reclaim_queue;
pub mod reclock;
pub mod retained_vfs;
pub mod rng;
pub mod runq;
pub mod sched;
mod scripted;
pub mod shm_cover;
pub mod shm_dirty;
pub mod shm_wb_plan;
pub mod shm_zap_plan;
pub mod sidedoor;
pub mod sidedoor_hal;
pub mod sigmail;
mod signal;
pub mod smol_net;
pub mod snap_scope;
pub mod snapshot;
pub mod snapshot_image;
pub(crate) mod snapshot_reader;
pub mod seal_frame;
pub mod seal_layout;
pub mod snapshot_seal;
pub mod stats;
pub mod syscall_policy;
pub mod tarfs;
pub mod tenant_ledger;
mod tenant_route;
pub mod thread;
pub mod timedwait;
pub(crate) mod unix_keys;
pub mod userns;
pub mod vdso;
pub mod vfs;
pub mod vfs_errno;
pub mod vfs_index;
pub mod vfs_index_merge;
pub mod vfs_index_step;
#[cfg(test)]
mod vfs_refine;
pub mod wake_ring;

#[cfg(fuzzing)]
pub mod fuzz_api;
#[cfg(test)]
mod fuzz_tests;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use hal::{BootInfo, kprintln};

/// Extra clean-build samples per workload (`workload-bench` feature).
/// Build-time `RK_WORKLOAD_SAMPLES=N` (aws-4way-bench.sh passes SAMPLES) gives
/// the rk row the same n as the baselines; default 7.
#[cfg(any(target_os = "uefi", target_os = "none"))]
const WORKLOAD_BENCH_REPEATS: usize = if cfg!(feature = "workload-bench") {
    parse_samples(option_env!("RK_WORKLOAD_SAMPLES"), 7)
} else {
    0
};

/// Compile-time decimal parse; a malformed value is a build error.
#[cfg(any(target_os = "uefi", target_os = "none"))]
const fn parse_samples(s: Option<&str>, default: usize) -> usize {
    let b = match s {
        Some(s) if !s.is_empty() => s.as_bytes(),
        _ => return default,
    };
    let (mut i, mut v) = (0, 0usize);
    while i < b.len() {
        assert!(b[i].is_ascii_digit(), "RK_WORKLOAD_SAMPLES must be decimal");
        v = v * 10 + (b[i] - b'0') as usize;
        i += 1;
    }
    assert!(
        v != 0 && v <= 1000,
        "RK_WORKLOAD_SAMPLES out of range 1..=1000"
    );
    v
}

/// Control-plane tenant memory quota applied at launch (frames, `u64::MAX`
/// = none), from the loader's `RkMemMax`.
static LAUNCH_MEM_QUOTA: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(u64::MAX);

/// Control-plane memory quota above launch usage for the memcg_accept
/// tenant (64 MiB). memcg_accept relies on this exact headroom.
#[cfg(any(target_os = "uefi", target_os = "none"))]
const MEMCG_ACCEPT_QUOTA_FRAMES: u64 = 16384;
/// Frames the Jcode acceptance may keep after its tree is dropped (64 MiB:
/// heap growth, page tables, live cache of the base rootfs).
#[cfg(feature = "jcode-workload")]
const JCODE_LEAK_BOUND_FRAMES: u64 = 16384;
/// Allowed shared_ro growth between two identical Jcode builds (4 MiB).
#[cfg(feature = "jcode-workload")]
const JCODE_RO_DRIFT_FRAMES: u64 = 1024;

/// CoW delta inode ceiling for the memcg_accept tenant (statfs f_files).
#[cfg(any(target_os = "uefi", target_os = "none"))]
const MEMCG_ACCEPT_MAX_INODES: usize = 2048;

#[cfg(all(
    feature = "memcg-peer-probe",
    any(target_os = "uefi", target_os = "none")
))]
mod memcg_peer_probe;

/// Report a failed workload sample as a structured acceptance failure
/// (one greppable `[acceptance] FAIL` line) and fail the run, not a panic.
#[cfg(any(target_os = "uefi", target_os = "none"))]
fn acceptance_fail(what: &str, sample: usize, status: i32) -> ! {
    kprintln!("[acceptance] FAIL {what} sample={sample} status={status}");
    hal::exit_qemu(0x11)
}

/// Acceptance runner only. The real workload must produce and execute its own
/// artifacts, not merely exit zero or print a toolchain version string.
#[cfg(any(target_os = "uefi", target_os = "none"))]
fn run_build_fixture(
    vfs: vfs::CowVfs,
    pid: i64,
    path: &str,
    argv: &[&str],
) -> (linux_abi::ProcessContext, i32) {
    run_build_fixture_in(vfs, pid, path, argv, "/workspace")
}

/// One `workload-bench` sample with the tenant's console output captured in
/// memory (printed only if the sample fails), matching the Linux baseline
/// harness (`>/dev/null 2>/tmp/err`): the synchronous UART otherwise costs
/// ~100k cycles per byte under KVM and dominated `write` in [acct].
#[cfg(any(target_os = "uefi", target_os = "none"))]
pub(crate) fn bench_sample<T>(f: impl FnOnce() -> (T, i32)) -> (T, i32) {
    linux_abi::console_capture_begin();
    let r = f();
    let out = linux_abi::console_capture_end();
    if r.1 != 0 {
        kprintln!(
            "[workload-bench] failed sample console output:\n{}",
            alloc::string::String::from_utf8_lossy(&out)
        );
    }
    r
}

#[cfg(any(target_os = "uefi", target_os = "none"))]
fn run_build_fixture_in(
    vfs: vfs::CowVfs,
    pid: i64,
    path: &str,
    argv: &[&str],
    cwd: &str,
) -> (linux_abi::ProcessContext, i32) {
    run_fixture_with_egress(vfs, pid, path, argv, cwd, inet::EgressPolicy::default())
}

// Only these trusted boot fixtures grant external endpoints. Never derive
// authority from a tenant executable name, argv, DNS reply or writable VFS.
#[cfg(any(target_os = "uefi", target_os = "none"))]
fn fixture_egress(ip: [u8; 4], port: u16, dns: bool) -> inet::EgressPolicy {
    let mut grants = alloc::vec![(6, ip, port)];
    if let Some(d) = linux_abi::external_dns().filter(|_| dns) {
        grants.push((17, d, 53));
        grants.push((6, d, 53));
    }
    inet::EgressPolicy::only(grants)
}

#[cfg(any(target_os = "uefi", target_os = "none"))]
fn run_fixture_with_egress(
    vfs: vfs::CowVfs,
    pid: i64,
    path: &str,
    argv: &[&str],
    cwd: &str,
    egress: inet::EgressPolicy,
) -> (linux_abi::ProcessContext, i32) {
    // Each ordinary acceptance launch gets an ephemeral principal. The low
    // half of the ID space is reserved for explicit operator assignments.
    let Some(word) = hal::rng::try_hardware_entropy_u64() else {
        kprintln!("[rust-kernel] fixture launch refused: no principal entropy");
        hal::exit_qemu(0x11);
    };
    let principal = word | (1 << 63);
    run_fixture_as(vfs, pid, path, argv, cwd, egress, principal)
}

#[cfg(any(target_os = "uefi", target_os = "none"))]
fn run_fixture_as(
    vfs: vfs::CowVfs,
    pid: i64,
    path: &str,
    argv: &[&str],
    cwd: &str,
    egress: inet::EgressPolicy,
    principal: u64,
) -> (linux_abi::ProcessContext, i32) {
    stats::reset();
    let t0 = hal::rng::rdtsc();
    let image = vfs.read_file("/", path).expect("fixture executable exists");
    let previous_pml4 = hal::paging::active_pml4();
    let pml4 = hal::paging::create_user_pml4().expect("fixture PML4");
    hal::paging::switch_pml4(pml4);
    let loaded = elf::load_elf64_with_interp_args_shared(
        &image,
        &vfs,
        "/",
        argv,
        &[
            "LD_LIBRARY_PATH=/usr/lib",
            "HOME=/workspace",
            "PATH=/bin",
            "TMPDIR=/workspace",
            "CARGO_HOME=/workspace/cargo-home",
            "RUSTC=/bin/rustc",
        ],
    )
    .expect("load acceptance fixture");
    let mut process = linux_abi::ProcessContext::new_with_egress(pid, vfs, egress)
        .with_snapshot_principal(core::num::NonZeroU64::new(principal).expect("fixture principal"));
    process.cwd = String::from(cwd);
    process.exe = String::from(path);
    linux_abi::set_current_process(process);
    // Release files the previous runs' dropped VFS forks left in the shared
    // page cache (their target/ outputs).
    linux_abi::sweep_shared_ro();
    // Every launch is a fresh tenant: fence it off from whoever ran here.
    // The HAL session tenant is what every Ring 3 entry/switch (BSP and
    // APs) gates on: core scheduling + barriers (`hal::percpu::ring3_gate`).
    let tenant = hal::percpu::begin_session();
    assert!(
        hal::mitigation::enter_tenant(tenant),
        "cross-tenant switch not fenced"
    );
    kprintln!(
        "[rust-kernel] acceptance entering {} heap={}K",
        path,
        hal::mm::heap_in_use() / 1024
    );
    let status = hal::percpu::with_dispatch_tenant(tenant, || {
        stats::user(|| {
            hal::syscall::enter_user_mode(loaded.entry_rip, loaded.user_rsp, linux_abi::handle_syscall)
        })
    });
    elf::unload_elf(loaded);
    let process = linux_abi::take_current_process().expect("fixture context");
    hal::paging::switch_pml4(previous_pml4);
    hal::paging::destroy_user_pml4(pml4).expect("release fixture address space");
    let cycles = hal::rng::rdtsc().wrapping_sub(t0);
    // Every address space of the session is gone (exit teardown frees child
    // PML4s without a per-page unmap): no leaf may still reference a shared
    // frame, or the frame would never be freed.
    // A leak is a kernel bug a tenant's syscalls may trigger: report it as a
    // structured failure (non-zero exit), never a panic.
    let late = linux_abi::OVERSLEEPS.swap(0, core::sync::atomic::Ordering::Relaxed);
    if late != 0 {
        kprintln!(
            "[acceptance] FAIL {path}: {late} timed sleepers overslept (BSP timer not re-armed)"
        );
        hal::exit_qemu(0x11);
    }
    let lost = linux_abi::LOST_WAKES.swap(0, core::sync::atomic::Ordering::Relaxed);
    if lost != 0 {
        kprintln!(
            "[acceptance] FAIL {path}: {lost} lost wakeups (all tasks blocked untimed for 5 s)"
        );
        hal::exit_qemu(0x11);
    }
    let mapped = hal::mm::shared_mapped_refs();
    if mapped != 0 {
        kprintln!("[acceptance] FAIL {path}: {mapped} shared-frame refs leaked by teardown");
        hal::exit_qemu(0x11);
    }
    let tsc_hz = hal::rng::tsc_hz().0.max(1);
    kprintln!(
        "[workload] {} {} status={} cycles={} ms={} frames_in_use={} shared_ro={} shared_freed={} heap={}K label={}",
        path,
        argv.get(1).copied().unwrap_or(""),
        status,
        cycles,
        (cycles as u128 * 1000 / tsc_hz as u128) as u64,
        hal::mm::frame_stats().0,
        linux_abi::shared_ro_frames(),
        hal::mm::shared_frame_stats().1,
        hal::mm::heap_in_use() / 1024,
        stats::summary_label()
    );
    stats::report(argv.get(1).copied().unwrap_or(path), cycles);
    let (fenced, fence_cyc) = hal::mitigation::switch_stats();
    kprintln!(
        "[side-channel] cross-tenant switches fenced={fenced} barrier_cycles_total={fence_cyc} avg={}",
        fence_cyc / fenced.max(1)
    );
    (process, status)
}

/// QEMU external-network acceptance test: real e1000 TX/RX + TCP + HTTP/1.0 GET to the
/// host through QEMU user networking (`10.0.2.2:18080`, served by `run-qemu-net.sh`).
fn e1000_external_http_test(dev: &hal::pci::PciDevice) {
    let hw = match hal::e1000::E1000::init(dev) {
        Ok(hw) => hw,
        Err(e) => panic!("e1000 init failed: {}", e),
    };
    let mut hw = hw;
    if hal::iommu::translates(dev) {
        match hw.stale_dma_probe() {
            Ok(n) => kprintln!(
                "[rust-kernel] P0.6 e1000 stale DMA ok: revoked buffer refused by gate, forced TX DMA blocked ({n} fault(s))"
            ),
            Err(e) => panic!("{}", e),
        }
    }
    let mac = hw.mac();
    kprintln!(
        "[rust-kernel] e1000 ok: mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link_up={}",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        hw.link_up()
    );
    let mut nic = smol_net::E1000Nic::new(hw);
    if cfg!(feature = "xboot-principal") {
        // Restricted QEMU slirp intentionally advertises no DHCP router.
        // Recovery fixtures need no network services. The host-worker probe
        // uses only its on-link guestfwd endpoint, never DNS or boot HTTP.
        let cfg = smol_net::Ipv4Config {
            addr: [10, 0, 2, 15],
            prefix: 24,
            gateway: [10, 0, 2, 2],
        };
        linux_abi::attach_external_nic(inet::ExtNic::E1000(nic), mac, cfg, None);
        return;
    }
    let (cfg, dns) = smol_net::dhcp_acquire(&mut nic, mac, 20_000, 20_000)
        .unwrap_or_else(|e| panic!("e1000 DHCP failed: {}", e));
    kprintln!(
        "[rust-kernel] NET ok: DHCP lease {:?}/{} gw {:?} dns {:?}",
        cfg.addr,
        cfg.prefix,
        cfg.gateway,
        dns
    );
    match smol_net::http_get(
        &mut nic,
        mac,
        cfg,
        ([10, 0, 2, 2], 18080),
        "10.0.2.2",
        "/rust-kernel-net-probe",
        20_000,
        20_000,
    ) {
        Ok(resp) => {
            let text = core::str::from_utf8(&resp).unwrap_or("<non-utf8>");
            let status = text.lines().next().unwrap_or("");
            let body = text.split("\r\n\r\n").nth(1).unwrap_or("").trim();
            kprintln!(
                "[rust-kernel] NET ok: external HTTP GET status=\"{}\" bytes={} tx_pkts={} rx_pkts={} body=\"{}\"",
                status,
                resp.len(),
                nic.hw().tx_packets(),
                nic.hw().rx_packets(),
                body
            );
            assert!(status.contains(" 200 "), "external HTTP GET was not 200");
            // Same GET with the CPU halted between polls (e1000 MSI wakeups).
            nic_irq_get_probe(
                "e1000",
                hal::trap::net_irq_live(),
                &mut nic,
                mac,
                cfg,
                ([10, 0, 2, 2], 18080),
                "10.0.2.2",
                "/rust-kernel-net-probe",
            );
        }
        // Only the net scripts serve 10.0.2.2:18080; a plain boot with QEMU's
        // default NIC must not die here. The net scripts require "NET ok".
        Err(e) => kprintln!(
            "[rust-kernel] NET probe: external HTTP GET failed: {} (tx_pkts={} rx_pkts={}); continuing",
            e,
            nic.hw().tx_packets(),
            nic.hw().rx_packets()
        ),
    }
    // Userspace AF_INET sockets reach non-loopback addresses through it.
    linux_abi::attach_external_nic(inet::ExtNic::E1000(nic), mac, cfg, dns);
    kprintln!("[rust-kernel] NET: e1000 attached to the AF_INET socket stack");
}

/// Interrupt-driven NVMe completion marker for the M24b rootfs stream:
/// `NVMe irq_live=true polls=0 irq_cmds=N irq_wakes=W device_irqs=D`.
/// `polls` counts waits that had to spin instead of halting; the backstop
/// tick is ~seconds, so D > 0 with polls=0 means the CQ's MSI-X woke the
/// waiter. Fatal on the QEMU scratch disk (CI gate); metal greps it.
#[cfg(any(target_os = "uefi", target_os = "none"))]
fn nvme_irq_marker(live: bool, irq0: u64, nv0: (u64, u64, u64), serial: &str) {
    let (c, w, s) = hal::nvme::irq_stats();
    let (cmds, wakes, polls) = (c - nv0.0, w - nv0.1, s - nv0.2);
    let irqs = hal::trap::device_irqs() - irq0;
    // Every command can complete before its waiter ever halts (vCPU descheduled
    // between doorbell and CQ check on a loaded host); the head doorbell then
    // empties the CQ and the device legitimately sends no MSI. That run proves
    // nothing either way, so it is UNEXERCISED, not FAILED. A broken route
    // still fails: waiters halt and only the backstop tick wakes them.
    let unexercised = wakes == 0 && irqs == 0;
    let ok = live && cmds > 0 && polls == 0 && (irqs > 0 || unexercised);
    kprintln!(
        "[rust-kernel] NVMe irq_live={live} polls={polls} irq_cmds={cmds} irq_wakes={wakes} device_irqs={irqs}{}",
        if !ok {
            " FAILED"
        } else if unexercised {
            " UNEXERCISED"
        } else {
            ""
        }
    );
    if serial == "rustkernel" {
        assert!(ok, "NVMe interrupt-driven completions not live");
    }
}

/// Freeze a mounted workload image as the lower layer: an O(1) fork whose
/// tenant charges start empty under the default inode ceiling.
fn image_lower_layer(mut image: vfs::CowVfs) -> vfs::CowVfs {
    // Both the eager and lazy rootfs loaders arrive here before tenant
    // code runs. Never promote a tenant-modified tree to an import base.
    image
        .seal_portable_base()
        .expect("invalid boot rootfs base");
    let mut tenant = image.fork();
    tenant.set_max_inodes(vfs::DEFAULT_MAX_INODES);
    tenant
}

/// M-lazy-1 page-in evidence after the first workload ran from the lazy
/// rootfs: files paged in, bytes read, shared-cache hits, hash failures.
fn lazy_pagein_marker() {
    use core::sync::atomic::Ordering::Relaxed;
    let (n, b, h, f) = (
        lazyfs::PAGE_INS.load(Relaxed),
        lazyfs::PAGE_IN_BYTES.load(Relaxed),
        lazyfs::CACHE_HITS.load(Relaxed),
        lazyfs::VERIFY_FAILS.load(Relaxed),
    );
    let ok = n > 0 && f == 0;
    kprintln!(
        "[rust-kernel] M-lazy-1 {}: page_ins={n} bytes={b} cache_hits={h} verify_fails={f} resident={} KiB",
        if ok { "ok" } else { "FAILED" },
        lazyfs::resident_bytes() / 1024
    );
    assert!(ok, "M-lazy-1: no verified page-ins");
}

/// M-lazy-1: mount an indexed rootfs tar (LBA 100) from its leading
/// `.rk-index` member alone (`lazyfs`). `None` (caller streams the whole
/// tar) when the image has no index or it fails to read or verify.
#[cfg(any(target_os = "uefi", target_os = "none"))]
fn mount_lazy_rootfs(
    ctrl: &mut hal::nvme::NvmeController,
    window: lazyfs::TarWindow,
    hdr: &[u8; 512],
    win: &mut [u8],
    cmds: &mut u64,
    vfs: &mut vfs::CowVfs,
) -> Option<usize> {
    let size = lazyfs::index_member_size(hdr)?;
    let mut lba = window.start.checked_add(1)?;
    if !window.contains(lba, size.div_ceil(4096) as u64 * 8) {
        return None;
    }
    let mut blob = alloc::vec::Vec::new();
    blob.try_reserve_exact(size).ok()?;
    while blob.len() < size {
        let n = win.len().min((size - blob.len()).div_ceil(4096) * 4096);
        let win = &mut win[..n];
        *cmds += 1;
        let ok = if win.len() > 4096 {
            ctrl.read_pages(lba, win).is_ok()
        } else {
            let page: &mut [u8; 4096] = (&mut win[..4096]).try_into().ok()?;
            ctrl.read_page(lba, page).is_ok()
        };
        if !ok {
            kprintln!("[rust-kernel] M-lazy-1: index read failed at LBA {lba}; eager fallback");
            return None;
        }
        let take = win.len().min(size - blob.len());
        blob.extend_from_slice(&win[..take]);
        lba += (win.len() / 512) as u64;
    }
    let entries = match window.parse(&blob) {
        Ok(e) => e,
        Err(e) => {
            kprintln!("[rust-kernel] M-lazy-1: {e}; eager fallback");
            return None;
        }
    };
    match lazyfs::mount_index(vfs, entries) {
        Ok(n) => Some(n),
        Err(e) => {
            kprintln!("[rust-kernel] M-lazy-1: {e}; eager fallback");
            None
        }
    }
}

/// Read-latency A/B on the M24b rootfs head: `N` alternating poll / IRQ
/// reads of one readahead window at LBA 100, medians in microseconds.
#[cfg(any(target_os = "uefi", target_os = "none"))]
fn nvme_irq_ab(ctrl: &mut hal::nvme::NvmeController, buf: &mut [u8]) {
    const N: usize = 11;
    if !ctrl.irq_capable() {
        kprintln!("[rust-kernel] NVMe A/B skipped: IO CQ not interrupt-capable");
        return;
    }
    let mut t = [[0u64; N]; 2];
    hal::trap::start_preempt_timer(hal::trap::lapic_base(), 0x1000_0000);
    for i in 0..N {
        for (mode, irq) in [(0, false), (1, true)] {
            ctrl.set_irq_wait(irq);
            let t0 = hal::rng::rdtsc();
            let ok = if buf.len() > 4096 {
                ctrl.read_pages(100, buf).is_ok()
            } else {
                let page: &mut [u8; 4096] = (&mut buf[..4096]).try_into().unwrap();
                ctrl.read_page(100, page).is_ok()
            };
            t[mode][i] = if ok {
                clock::tsc_to_ns(hal::rng::rdtsc().wrapping_sub(t0)) / 1_000
            } else {
                u64::MAX
            };
        }
    }
    hal::trap::stop_preempt_timer();
    ctrl.set_irq_wait(false);
    for m in &mut t {
        m.sort_unstable();
    }
    kprintln!(
        "[rust-kernel] NVMe A/B read {} KiB x{N}: poll median={}us min={}us, irq median={}us min={}us",
        buf.len() / 1024,
        t[0][N / 2],
        t[0][0],
        t[1][N / 2],
        t[1][0]
    );
}

/// Interrupt-driven NIC completion probe: one HTTP GET with the CPU halted
/// between polls (`http_get` with `spin_per_ms == 0`). The LAPIC tick is armed
/// with a period far longer than the exchange (~seconds), so a GET that
/// finishes in a few ms with a handful of wakeups was driven by the NIC's MSI
/// completions, not by a timer. Prints the `<label> irq_live=.. nic_1ms_polls=..`
/// marker the metal launchers check; `nic_1ms_polls` counts loop iterations
/// that could not halt and busy-polled instead.
fn nic_irq_get_probe<D: smoltcp::phy::Device>(
    label: &str,
    live: bool,
    nic: &mut D,
    mac: [u8; 6],
    cfg: smol_net::Ipv4Config,
    server: ([u8; 4], u16),
    host: &str,
    path: &str,
) {
    if !live {
        kprintln!(
            "[rust-kernel] {label} irq_live=false: no interrupt-mode completions (1 ms NIC poll fallback)"
        );
        return;
    }
    let (irq0, wakes0, spins0) = (
        hal::trap::device_irqs(),
        smol_net::irq_wait_wakes(),
        smol_net::irq_wait_spins(),
    );
    hal::trap::start_preempt_timer(hal::trap::lapic_base(), 0x1000_0000);
    let t0 = hal::rng::rdtsc();
    let r = smol_net::http_get(nic, mac, cfg, server, host, path, 20_000, 0);
    let us = clock::tsc_to_ns(hal::rng::rdtsc().wrapping_sub(t0)) / 1_000;
    hal::trap::stop_preempt_timer();
    let (irqs, wakes, spins) = (
        hal::trap::device_irqs() - irq0,
        smol_net::irq_wait_wakes() - wakes0,
        smol_net::irq_wait_spins() - spins0,
    );
    match r {
        Ok(resp) => kprintln!(
            "[rust-kernel] {label} irq_live=true nic_1ms_polls={spins} device_irqs={irqs} hlt_wakes={wakes} over {us} us: HTTP GET {path} ({} bytes), CPU halted between polls",
            resp.len()
        ),
        Err(e) => kprintln!(
            "[rust-kernel] {label} irq_live=true FAILED: interrupt-driven HTTP GET {path}: {e} (device_irqs={irqs} hlt_wakes={wakes} nic_1ms_polls={spins} over {us} us)"
        ),
    }
}

/// AWS ENA external exchange: DHCP lease from the VPC, then a real TCP/HTTP GET to the
/// Nitro instance metadata service (IMDSv1, link-local, reached through the ENA data path).
/// Failures are reported, never fatal, so non-ENA boots and diagnostics keep running.
fn ena_external_http_test(
    nic: &mut smol_net::EnaNic,
) -> Option<(smol_net::Ipv4Config, Option<[u8; 4]>)> {
    let mac = nic.mac();
    kprintln!(
        "[rust-kernel] ENA mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    );
    let (cfg, dns) = match smol_net::dhcp_acquire(nic, mac, 30_000, 20_000) {
        Ok(v) => v,
        Err(e) => {
            kprintln!(
                "[rust-kernel] ENA NET FAILED: {} (tx_pkts={} rx_pkts={})",
                e,
                nic.tx_packets(),
                nic.rx_packets()
            );
            return None;
        }
    };
    kprintln!(
        "[rust-kernel] ENA NET ok: DHCP lease {:?}/{} gw {:?} dns {:?} (tx_pkts={} rx_pkts={})",
        cfg.addr,
        cfg.prefix,
        cfg.gateway,
        dns,
        nic.tx_packets(),
        nic.rx_packets()
    );
    // The lease outlives any later probe failure: the caller attaches it.
    let lease = Some((cfg, dns));
    let mut imds_public_ip: Option<alloc::string::String> = None;
    for path in [
        "/latest/meta-data/instance-id",
        "/latest/meta-data/public-ipv4",
    ] {
        match smol_net::http_get(
            nic,
            mac,
            cfg,
            ([169, 254, 169, 254], 80),
            "169.254.169.254",
            path,
            20_000,
            20_000,
        ) {
            Ok(resp) => {
                let text = core::str::from_utf8(&resp).unwrap_or("<non-utf8>");
                let status = text.lines().next().unwrap_or("");
                let body = text.split("\r\n\r\n").nth(1).unwrap_or("").trim();
                if path.ends_with("instance-id") && status.contains(" 200 ") {
                    stats::verdict(stats::Verdict::EnaImdsHttp);
                    stats::set_imds_instance_id(body);
                }
                if path.ends_with("public-ipv4") {
                    imds_public_ip = Some(alloc::string::String::from(body));
                }
                kprintln!(
                    "[rust-kernel] ENA NET ok: external HTTP GET {} status=\"{}\" bytes={} tx_pkts={} rx_pkts={} body=\"{}\"",
                    path,
                    status,
                    resp.len(),
                    nic.tx_packets(),
                    nic.rx_packets(),
                    body
                );
            }
            Err(e) => kprintln!(
                "[rust-kernel] ENA NET FAILED: HTTP GET {}: {} (tx_pkts={} rx_pkts={})",
                path,
                e,
                nic.tx_packets(),
                nic.rx_packets()
            ),
        }
    }
    // Interrupt-driven completions: the same IMDS GET, but between polls the
    // CPU halts and only ENA MSI-X (or a deliberately slow tick) wakes it.
    let live = nic.hw_mut().enable_irq();
    nic_irq_get_probe(
        "ENA",
        live,
        nic,
        mac,
        cfg,
        ([169, 254, 169, 254], 80),
        "169.254.169.254",
        "/latest/meta-data/instance-id",
    );
    // Internet-routed exchange (beyond link-local IMDS): resolve a public AWS
    // endpoint through the VPC resolver, then GET it via the VPC gateway. The
    // body echoes our public source IP, cross-checked against IMDS.
    let host = "checkip.amazonaws.com";
    let Some(dns) = dns else {
        kprintln!("[rust-kernel] ENA NET FAILED: internet test: DHCP lease has no DNS server");
        return lease;
    };
    let addr = match smol_net::dns_resolve_a(nic, mac, cfg, dns, host, 20_000, 20_000) {
        Ok(a) => a,
        Err(e) => {
            kprintln!("[rust-kernel] ENA NET FAILED: DNS {}: {}", host, e);
            return lease;
        }
    };
    match smol_net::http_get(nic, mac, cfg, (addr, 80), host, "/", 20_000, 20_000) {
        Ok(resp) => {
            let text = core::str::from_utf8(&resp).unwrap_or("<non-utf8>");
            let status = text.lines().next().unwrap_or("");
            let body = text.split("\r\n\r\n").nth(1).unwrap_or("").trim();
            let matches = imds_public_ip.as_deref() == Some(body);
            if matches {
                stats::verdict(stats::Verdict::EnaInternetHttp);
            }
            kprintln!(
                "[rust-kernel] ENA NET ok: internet HTTP GET http://{}/ via {:?} status=\"{}\" body=\"{}\" matches_imds_public_ip={} tx_pkts={} rx_pkts={}",
                host,
                addr,
                status,
                body,
                matches,
                nic.tx_packets(),
                nic.rx_packets()
            );
        }
        Err(e) => kprintln!(
            "[rust-kernel] ENA NET FAILED: internet HTTP GET {} via {:?}: {}",
            host,
            addr,
            e
        ),
    }
    lease
}

/// Hand the existing queues to AF_INET after checking their health. Never
/// allocate replacement rings: a reset does not prove the old DMA stopped.
fn ena_attach_external(mut nic: smol_net::EnaNic, cfg: smol_net::Ipv4Config, dns: Option<[u8; 4]>) {
    let mac = nic.mac();
    let irq = nic.hw_mut().enable_irq();
    match smol_net::http_get(
        &mut nic,
        mac,
        cfg,
        ([169, 254, 169, 254], 80),
        "169.254.169.254",
        "/latest/meta-data/instance-id",
        20_000,
        20_000,
    ) {
        Ok(resp) if resp.starts_with(b"HTTP/1.1 200") || resp.starts_with(b"HTTP/1.0 200") => {}
        Ok(resp) => {
            let line = core::str::from_utf8(&resp)
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("");
            kprintln!("[rust-kernel] ENA attach FAILED: health GET status=\"{line}\"");
            return;
        }
        Err(e) => {
            kprintln!("[rust-kernel] ENA attach FAILED: health GET: {e}");
            return;
        }
    }
    let addr = cfg.addr;
    linux_abi::attach_external_nic(inet::ExtNic::Ena(nic), mac, cfg, dns);
    kprintln!(
        "[rust-kernel] NET: ENA attached to the AF_INET socket stack (addr {addr:?}, dns {dns:?}, irq_live={irq})"
    );
}

/// P0.6 on metal: ENA stale-DMA gate (after the network tests, since the forced
/// DMA fault may leave the TX queue unusable).
fn ena_stale_dma_test(nic: &mut smol_net::EnaNic) -> bool {
    if !nic.hw().iommu_translated() {
        kprintln!("[rust-kernel] P0.6 ENA stale DMA skipped: ENA not IOMMU-translated");
        return true;
    }
    match nic.hw_mut().stale_dma_probe() {
        Ok(n) => {
            kprintln!(
                "[rust-kernel] P0.6 ENA stale DMA ok: revoked buffer refused by gate, forced TX DMA blocked ({n} fault(s))"
            );
            true
        }
        Err(e) => {
            kprintln!("[rust-kernel] P0.6 ENA stale DMA FAILED: {e}");
            false
        }
    }
}

/// Main entry point for the safe Rust core kernel.
/// Test build only: recurse with 4 KiB frames until the boot stack guard faults.
#[cfg(feature = "stack-guard-test-boot")]
#[inline(never)]
fn boot_stack_overflow(depth: u64) -> u64 {
    let mut frame = [0u8; 4096];
    frame[0] = depth as u8;
    let frame = core::hint::black_box(frame);
    if depth == 0 {
        return frame[0] as u64;
    }
    boot_stack_overflow(depth - 1) + core::hint::black_box(frame[4095]) as u64
}

pub fn kmain(boot_info: &BootInfo) -> ! {
    kprintln!("[rust-kernel] boot ok (framekernel, safe core)");
    kprintln!(
        "[rust-kernel] UEFI ExitBootServices ok: {} usable regions, {} MiB usable RAM",
        boot_info.usable_region_count,
        boot_info.total_usable_bytes / (1024 * 1024),
    );
    // Check before mandatory boot fixtures. Each secret still requires its
    // own successful draws: a successful probe is not an entropy reserve.
    if hal::rng::try_hardware_entropy_u64().is_none() {
        kprintln!("[rust-kernel] launch refused: hardware entropy unavailable");
        hal::exit_qemu(0x11);
    }
    match boot_info.rsdp_addr {
        Some(addr) => kprintln!("[rust-kernel] ACPI RSDP @ {addr:#x}"),
        None => kprintln!("[rust-kernel] ACPI RSDP: not found"),
    }

    assert!(
        boot_info.usable_region_count > 0,
        "expected usable RAM regions"
    );
    assert!(
        boot_info.total_usable_bytes >= 64 * 1024 * 1024,
        "expected >= 64 MiB usable RAM"
    );
    assert!(
        boot_info.rsdp_addr.is_some(),
        "expected ACPI RSDP from UEFI"
    );

    hal::trap::init();
    hal::trap::set_page_fault_handler(linux_abi::handle_page_fault);
    hal::trap::set_user_fault_exit_code(linux_abi::SIGSEGV_STATUS);
    hal::syscall::set_user_fault_hook(Some(linux_abi::user_fault_hook));
    hal::syscall::set_user_signal_hook(Some(linux_abi::user_signal_hook));
    let bp_count = hal::trap::trigger_breakpoint_selftest();
    assert_eq!(bp_count, 1, "expected #BP handler to run once");

    // Initialize physical frame allocator and adaptive kernel heap:
    // 32 MiB on 256 MiB QEMU, 512 MiB on >=1 GiB QEMU/AWS hosts (for rustc/libLLVM rootfs).
    let usable_bytes: u64 = boot_info.usable_regions().iter().map(|r| r.len).sum();
    let heap_pages = if cfg!(feature = "jcode-workload") && usable_bytes >= 15 * 1024 * 1024 * 1024
    {
        // VFS file data now lives in frames, not the heap: a full honest
        // Jcode build peaks at ~70 MiB of heap, and the old 11 GiB heap left
        // too few frames, so rustc (aws-sdk-bedrock) hit a frame-OOM SIGSEGV.
        524_288 // 2 GiB
    } else if cfg!(feature = "jcode-workload") && usable_bytes >= 12 * 1024 * 1024 * 1024 {
        1_572_864 // 6 GiB
    } else if usable_bytes >= 3840 * 1024 * 1024 {
        655_360 // 2560 MiB: rootfs + vendored-registry Cargo workloads
    } else if usable_bytes >= 2304 * 1024 * 1024 {
        393_216 // 1536 MiB (1.5 GiB)
    } else if usable_bytes >= 1536 * 1024 * 1024 {
        262_144 // 1024 MiB (1 GiB)
    } else if usable_bytes >= 1024 * 1024 * 1024 {
        131_072 // 512 MiB
    } else {
        8192 // 32 MiB
    };
    let (total_frames, heap_pages) = hal::mm::init(boot_info, heap_pages);
    // Tenant launch: the control-plane quota (parent cgroup memory.max) is
    // in force before any Ring 3 code runs; the tenant can only lower it.
    if let hal::boot::MemQuotaSource::Firmware(frames) = boot_info.mem_quota {
        LAUNCH_MEM_QUOTA.store(frames, core::sync::atomic::Ordering::Relaxed);
        linux_abi::set_memcg_quota_for(tenant_ledger::LAUNCH_TENANT, frames);
        kprintln!("[rust-kernel] memcg launch quota: {} frames", frames);
    }
    kprintln!(
        "[rust-kernel] mm init ok: {} total frames ({} MiB), {} MiB kernel heap",
        total_frames,
        (total_frames * hal::PAGE_SIZE) / (1024 * 1024),
        (heap_pages * hal::PAGE_SIZE) / (1024 * 1024),
    );

    // Frame alloc/dealloc/reuse self-test.
    let f1 = hal::mm::alloc_frame().expect("alloc frame 1");
    let f2 = hal::mm::alloc_frame().expect("alloc frame 2");
    assert_ne!(f1.addr(), f2.addr());
    let f1_addr = f1.addr();
    hal::mm::dealloc_frame(f1);
    let f3 = hal::mm::alloc_frame().expect("alloc frame 3");
    assert_eq!(f3.addr(), f1_addr, "expected recycled frame reuse");
    hal::mm::dealloc_frame(f2);
    hal::mm::dealloc_frame(f3);

    // Kernel heap (`alloc`) self-test inside `#![forbid(unsafe_code)]`.
    let b = Box::new(0xDEAD_BEEFu64);
    assert_eq!(*b, 0xDEAD_BEEF);
    let mut v: Vec<u64> = Vec::with_capacity(64);
    for i in 0..64 {
        v.push(i * i);
    }
    assert_eq!(v[63], 63 * 63);
    let s = String::from("rust-kernel-heap-ok");
    assert_eq!(s.as_str(), "rust-kernel-heap-ok");

    // ACPI MADT CPU topology discovery + LAPIC periodic timer self-test.
    let rsdp = boot_info.rsdp_addr.expect("ACPI RSDP required");
    let topo = hal::acpi::parse_topology(rsdp).expect("ACPI MADT parse failed");
    kprintln!(
        "[rust-kernel] ACPI MADT ok: {} CPUs (APIC IDs {:?}), LAPIC @ {:#x}",
        topo.cpu_count,
        topo.apic_ids(),
        topo.lapic_addr,
    );
    assert!(topo.cpu_count >= 1, "expected at least 1 CPU in MADT");
    // Cross-tenant side-channel barriers: fixed once from CPUID and
    // IA32_ARCH_CAPABILITIES, issued by `hal::mitigation::enter_tenant`.
    let (caps, policy) = hal::mitigation::init();
    kprintln!(
        "[rust-kernel] side-channel policy: ibpb={} verw={} l1d_flush={} (cpuid ibpb={} md_clear={} flush_cmd={} arch_caps={:#x})",
        policy.ibpb,
        policy.verw,
        policy.l1d,
        caps.ibpb,
        caps.md_clear,
        caps.l1d_flush,
        caps.arch_caps
    );

    // M6b: Wake SMP Application Processors (APs) via INIT-SIPI-SIPI
    if topo.cpu_count > 1 {
        let ids = topo.apic_ids();
        let online = hal::smp::start_aps(topo.lapic_addr, ids);
        kprintln!(
            "[rust-kernel] SMP bring-up ok: {online}/{} CPUs online (BSP-only entry: {} APs SYSCALL off, {} refused)",
            topo.cpu_count,
            hal::syscall::bsp_only_entry_stats().0,
            hal::syscall::bsp_only_entry_stats().1
        );
        kprintln!(
            "[rust-kernel] P0.5 syscall stacks: {} distinct per-AP guarded stacks",
            hal::syscall::distinct_syscall_stacks(online as usize)
        );
        let (private_tss, nmi_ok) = hal::trap::trap_tables_report();
        kprintln!(
            "[rust-kernel] P0.5 trap tables: {private_tss} APs with private TSS/IST (#DF, NMI, RSP0), NMI gate ok={nmi_ok}"
        );
        kprintln!(
            "[rust-kernel] P0.5 NMI IPI: taken on own IST2 by {}/{} APs (kernel context)",
            hal::trap::nmi_ap_selftest(),
            online.saturating_sub(1)
        );
        report_memtypes();
        let resched_acks = hal::percpu::resched_selftest();
        kprintln!(
            "[rust-kernel] P0.5 percpu: ids consistent={} resched IPI acked by {resched_acks}/{} APs, ap_entry_allowed={}",
            hal::percpu::identities_consistent(),
            online.saturating_sub(1),
            hal::percpu::ap_entry_allowed()
        );
        ap_ring3_probe(online as usize);
        match hal::tlb::selftest() {
            Ok(n) => kprintln!("[rust-kernel] P0 TLB shootdown ok: acked by {n} APs"),
            Err(e) => panic!("{e}"),
        }
        assert_eq!(
            online as usize, topo.cpu_count,
            "expected all MADT CPUs online"
        );
    }

    // M6c: Live callee-saved kernel context switch self-test
    assert!(
        hal::context::selftest(),
        "M6c: context switch selftest failed"
    );
    kprintln!("[rust-kernel] M6c ok: x86_64 callee-saved context switch verified");

    let ticks = hal::trap::lapic_timer_selftest(topo.lapic_addr, 5);
    kprintln!("[rust-kernel] LAPIC timer ok: received {ticks} ticks");
    assert!(ticks >= 5, "expected >= 5 LAPIC timer ticks");

    // PCIe bus enumeration + NVMe controller BAR0 MMIO probe.
    let mut pci_devs = [hal::pci::PciDevice::EMPTY; hal::pci::MAX_PCI_DEVICES];
    let pci_count = hal::pci::enumerate(&mut pci_devs);
    kprintln!("[rust-kernel] PCIe scan ok: {} devices found", pci_count);
    for d in &pci_devs[..pci_count] {
        kprintln!(
            "[pci] {:02x}:{:02x}.{} {:04x}:{:04x} class {:02x}{:02x}{:02x} bar0={:#x}",
            d.bus,
            d.dev,
            d.func,
            d.vendor_id,
            d.device_id,
            d.class,
            d.subclass,
            d.prog_if,
            d.bar0
        );
    }
    assert!(pci_count > 0, "expected PCIe devices on q35/bare-metal");
    // Legacy-BIOS Nitro .metal firmware leaves the ENA BAR0 unassigned: size it and
    // place it inside the upstream bridge window (like Linux's resource assignment).
    // The same holds for hot-attached EBS NVMe data volumes (e.g. the workload rootfs).
    let mut used = [(0u64, 0u64); hal::pci::MAX_PCI_DEVICES];
    let mut nused = 0;
    // Every assigned memory BAR (not just BAR0) is off-limits when placing.
    let mut used_hi = [(0u64, 0u64); 4 * hal::pci::MAX_PCI_DEVICES];
    let mut nused_hi = 0;
    for d in &pci_devs[..pci_count] {
        if d.bar0 != 0 {
            let (_, size) = hal::pci::probe_bar(d, 0);
            used[nused] = (d.bar0, d.bar0 + size.max(1) - 1);
            nused += 1;
        }
        for bir in 1..6u8 {
            if let Some(base) = hal::pci::bar_base(d, bir) {
                let (_, size) = hal::pci::probe_bar(d, bir);
                if size != 0 && nused_hi < used_hi.len() {
                    used_hi[nused_hi] = (base, base + size - 1);
                    nused_hi += 1;
                }
            }
        }
    }
    for d in pci_devs[..pci_count].iter_mut() {
        if !(d.is_aws_ena() || d.is_nvme()) || d.bar0 != 0 {
            continue;
        }
        let mut br = [hal::pci::PciBridge {
            bus: 0,
            dev: 0,
            func: 0,
            secondary: 0,
            subordinate: 0,
            mem: None,
            pref: None,
        }; 64];
        let nb = hal::pci::bridges(&mut br);
        for b in br[..nb]
            .iter()
            .filter(|b| b.secondary <= d.bus && d.bus <= b.subordinate)
        {
            kprintln!(
                "[pci] bridge {:02x}:{:02x}.{} bus {:02x}-{:02x} mem={:x?} pref={:x?}",
                b.bus,
                b.dev,
                b.func,
                b.secondary,
                b.subordinate,
                b.mem,
                b.pref
            );
        }
        for i in 0..6 {
            let (raw, size) = hal::pci::probe_bar(d, i);
            kprintln!(
                "[pci] {:02x}:{:02x} BAR{} raw={:#x} size={:#x}",
                d.bus,
                d.dev,
                i,
                raw,
                size
            );
        }
        match hal::pci::assign_unassigned_bar0(d, &br[..nb], &used[..nused]) {
            Ok(a) => {
                let (_, size) = hal::pci::probe_bar(d, 0);
                if nused < used.len() {
                    used[nused] = (a, a + size.max(1) - 1);
                    nused += 1;
                }
                kprintln!(
                    "[pci] {:02x}:{:02x}.{} BAR0 assigned at {:#x} (size {:#x})",
                    d.bus,
                    d.dev,
                    d.func,
                    a,
                    size
                );
            }
            Err(e) => kprintln!(
                "[pci] {:02x}:{:02x}.{} BAR0 assignment FAILED: {}",
                d.bus,
                d.dev,
                d.func,
                e
            ),
        }
    }
    // c8a.metal firmware also leaves the ENA device-memory BAR2 (LLQ rings,
    // 64-bit prefetchable) at zero; without it TX falls back to host placement,
    // which that device refuses (CREATE_SQ status 6). Assign it like Linux.
    for d in pci_devs[..pci_count].iter_mut() {
        if !d.is_aws_ena() || hal::pci::bar_base(d, 2).is_some() {
            continue;
        }
        let mut br = [hal::pci::PciBridge {
            bus: 0,
            dev: 0,
            func: 0,
            secondary: 0,
            subordinate: 0,
            mem: None,
            pref: None,
        }; 64];
        let nb = hal::pci::bridges(&mut br);
        let mut all = [(0u64, 0u64); 5 * hal::pci::MAX_PCI_DEVICES];
        let n = nused + nused_hi;
        all[..nused].copy_from_slice(&used[..nused]);
        all[nused..n].copy_from_slice(&used_hi[..nused_hi]);
        match hal::pci::assign_unassigned_bar(d, 2, &br[..nb], &all[..n]) {
            Ok(a) => {
                let (_, size) = hal::pci::probe_bar(d, 2);
                if nused_hi < used_hi.len() {
                    used_hi[nused_hi] = (a, a + size.max(1) - 1);
                    nused_hi += 1;
                }
                kprintln!(
                    "[pci] {:02x}:{:02x}.{} BAR2 assigned at {:#x} (size {:#x})",
                    d.bus,
                    d.dev,
                    d.func,
                    a,
                    size
                );
            }
            Err(e) => kprintln!(
                "[pci] {:02x}:{:02x}.{} BAR2 assignment FAILED: {}",
                d.bus,
                d.dev,
                d.func,
                e
            ),
        }
    }
    let mut nvme_found = false;
    #[cfg(any(target_os = "uefi", target_os = "none"))]
    let mut dyn_vfs_opt: Option<vfs::CowVfs> = None;
    for dev in &pci_devs[..pci_count] {
        if let Some(info) = hal::nvme::probe_controller(dev) {
            kprintln!(
                "[rust-kernel] NVMe controller ok: v{}.{}.{}, BAR0={:#x}, max_q={}",
                info.version_major,
                info.version_minor,
                info.version_tertiary,
                info.bar0_phys,
                info.max_queue_entries,
            );
            // Fail closed, never panic: an IOMMU refusal (device not covered
            // by any remapping unit, unit failed) leaves bus mastering off
            // and the controller unused.
            let serial = match hal::nvme::selftest(dev) {
                Ok(s) => s,
                Err(e) => {
                    kprintln!(
                        "[rust-kernel] NVMe {:02x}:{:02x}.{} disabled: {e} (fail-closed, no bus mastering)",
                        dev.bus,
                        dev.dev,
                        dev.func
                    );
                    stats::verdict(stats::Verdict::NvmeDisabled);
                    continue;
                }
            };
            stats::verdict(stats::Verdict::NvmeOk);
            nvme_found = true;
            let serial_str = core::str::from_utf8(&serial).unwrap_or("?").trim();
            kprintln!("[rust-kernel] NVMe DMA R/W ok: serial=\"{serial_str}\"");

            // M6e: NVMe-backed CAS block store persistence roundtrip (LBA 1 on QEMU scratch disk)
            #[cfg(target_os = "uefi")]
            if serial_str == "rustkernel" {
                let mut ctrl = hal::nvme::NvmeController::init(dev).expect("M6e: nvme init");
                let mut cas = cas::SharedCasCache::new(64 * 1024);
                let payload = b"justrust-cas-rlib-block-v1";
                let (digest, blob) = cas
                    .intern(payload, cas::Label::Public)
                    .expect("M6e: cas intern");
                let mut sector = [0u8; 512];
                sector[..4].copy_from_slice(&(blob.len() as u32).to_le_bytes());
                sector[4..4 + blob.len()].copy_from_slice(&blob);
                ctrl.write_sector(1, &sector)
                    .expect("M6e: nvme write LBA 1");
                let mut read_sec = [0u8; 512];
                ctrl.read_sector(1, &mut read_sec)
                    .expect("M6e: nvme read LBA 1");
                let rlen = u32::from_le_bytes(read_sec[..4].try_into().unwrap()) as usize;
                let mut cas2 = cas::SharedCasCache::new(64 * 1024);
                let (digest2, blob2) = cas2
                    .intern(&read_sec[4..4 + rlen], cas::Label::Public)
                    .expect("M6e: cas2 intern");
                assert_eq!(
                    digest, digest2,
                    "M6e: CAS digest mismatch after NVMe roundtrip"
                );
                assert_eq!(
                    &*blob2, payload,
                    "M6e: CAS payload mismatch after NVMe roundtrip"
                );
                kprintln!(
                    "[rust-kernel] M6e ok: NVMe-backed CAS block store roundtrip verified (LBA 1)"
                );

                // M20a-b: Stream a USTAR tar rootfs containing a real Ring 3 ELF64 to/from NVMe (LBA 16+)
                static NVME_HELLO_ELF: &[u8] = include_bytes!("../../../target/usertest-hello.elf");
                let tar = tarfs::build_ustar(&[("bin/hello", NVME_HELLO_ELF)]);
                let sectors =
                    tarfs::write_tar_to_nvme(|lba, sec| ctrl.write_sector(lba, sec), 16, &tar)
                        .expect("M20: write_tar_to_nvme failed");
                let mut nvme_vfs = vfs::CowVfs::new(512 * 1024);
                let mounted = tarfs::mount_tar_from_nvme(
                    |lba, sec| ctrl.read_sector(lba, sec),
                    16,
                    sectors,
                    &mut nvme_vfs,
                )
                .expect("M20: mount_tar_from_nvme failed");
                assert_eq!(mounted, 1);
                assert_eq!(
                    nvme_vfs.read_file("/", "/bin/hello").unwrap().len(),
                    NVME_HELLO_ELF.len()
                );
                kprintln!(
                    "[rust-kernel] M20a ok: streamed {} NVMe sectors (LBA 16..{}) into CowVfs tarfs (/bin/hello = {} B)",
                    sectors,
                    16 + sectors,
                    NVME_HELLO_ELF.len()
                );
                // M23b: Save NVMe-mounted /bin/hello bytes for Ring 3 execution after paging::init()
                let nvme_elf_bytes = nvme_vfs.read_file("/", "/bin/hello").unwrap();
                assert_eq!(&*nvme_elf_bytes, NVME_HELLO_ELF);

                // M51: Verify LazyTarIndex on-demand NVMe block reads (0 payload bytes loaded at scan time)
                let lazy_idx = tarfs::LazyTarIndex::scan_nvme(
                    |lba, sec| ctrl.read_sector(lba, sec),
                    16,
                    sectors as u64,
                )
                .expect("M51: LazyTarIndex::scan_nvme failed");
                assert_eq!(lazy_idx.len(), 1);
                let lazy_hello = lazy_idx
                    .read_file(|lba, sec| ctrl.read_sector(lba, sec), "/bin/hello")
                    .expect("M51: LazyTarIndex::read_file failed");
                assert_eq!(&lazy_hello[..], NVME_HELLO_ELF);
                kprintln!(
                    "[rust-kernel] M51 ok: LazyTarIndex on-demand NVMe scan + read verified ({} B)",
                    lazy_hello.len()
                );
            }
            // M24b / M26a: If LBA 100 holds a dynamic glibc or rustc rootfs tar, mount it into CowVfs.
            // Read-only, and probed on every controller (QEMU scratch disk or an AWS
            // EBS rootfs volume), so the workload rootfs does not need to share the
            // boot disk. The hybrid boot image keeps LBA 34..2047 zeroed, so the
            // boot volume never matches. All destructive write tests above stay
            // gated on the QEMU `rustkernel` serial.
            #[cfg(any(target_os = "uefi", target_os = "none"))]
            if dyn_vfs_opt.is_none() {
                let mut ctrl = hal::nvme::NvmeController::init_irq(dev).expect("M24b: nvme init");
                let mut probe_sec = [0u8; 512];
                if ctrl.read_sector(100, &mut probe_sec).is_ok() && &probe_sec[257..262] == b"ustar"
                {
                    let max_tar_sectors = if cfg!(feature = "jcode-workload") {
                        8_388_608
                    } else if heap_pages >= 131_072 {
                        2_000_000
                    } else {
                        6_000
                    };
                    let mut dvfs = vfs::CowVfs::new(if cfg!(feature = "jcode-workload") {
                        // Disk-delta quota: an honest Jcode debug build's target
                        // dir (incremental) outgrows 4 GiB; frames hold the data.
                        9 * 1024 * 1024 * 1024
                    } else if heap_pages >= 131_072 {
                        // 4 GiB: the 2048 MiB snap bench workspace (plus its
                        // checkpoint churn) must fit; 950 MiB gave ENOSPC.
                        4 * 1024 * 1024 * 1024
                    } else {
                        16 * 1024 * 1024
                    });
                    // The image is the read-only lower layer, not tenant
                    // delta: lift the inode ceiling for the mount (the Jcode
                    // rootfs has ~70k names) and hand tenants an O(1) fork
                    // with fresh charges and the default ceiling.
                    dvfs.set_max_inodes(usize::MAX);
                    // Sequential readahead window: one multi-page NVMe
                    // command (up to 1 MiB, MDTS-limited) instead of one per 4 KiB.
                    let win = ctrl.max_read_bytes().max(4096);
                    let win_sectors = (win / 512) as u64;
                    let mut cache = alloc::vec![0u8; win];
                    let mut cached = None;
                    let window = lazyfs::TarWindow {
                        start: 100,
                        sectors: max_tar_sectors as u64,
                    };
                    if window.contains(100, win_sectors) {
                        nvme_irq_ab(&mut ctrl, &mut cache);
                    }
                    // Interrupt-driven completions for the rootfs stream: the
                    // waiter halts until the CQ's MSI-X (slow backstop tick).
                    let irq_live = ctrl.set_irq_wait(true);
                    if irq_live {
                        hal::trap::start_preempt_timer(hal::trap::lapic_base(), 0x1000_0000);
                    }
                    let (irq_before, nv_before) =
                        (hal::trap::device_irqs(), hal::nvme::irq_stats());
                    // One halt-before-poll Flush: the CQE is never consumed
                    // early, so a live route always yields device_irqs > 0.
                    if irq_live {
                        if let Err(e) = ctrl.irq_probe() {
                            kprintln!("[rust-kernel] NVMe irq probe failed: {e}");
                        }
                    }
                    let t0 = hal::rng::rdtsc();
                    let mut cmds = 0u64;
                    // M-lazy-1 (opt-in `lazy-rootfs`): an indexed image mounts
                    // from its `.rk-index` member alone; file bytes page in on
                    // first read. Off by default until steady-state reads
                    // match eager (n=10 A/B: 40-concurrency +62%).
                    let lazy_n = if !cfg!(feature = "lazy-rootfs") {
                        None
                    } else {
                        mount_lazy_rootfs(
                            &mut ctrl, window, &probe_sec, &mut cache, &mut cmds, &mut dvfs,
                        )
                    };
                    // CI gate: an indexed image on the QEMU scratch disk must
                    // mount lazily (no silent eager fallback).
                    if serial_str == "rustkernel"
                        && cfg!(feature = "lazy-rootfs")
                        && lazyfs::index_member_size(&probe_sec).is_some()
                    {
                        assert!(
                            lazy_n.is_some(),
                            "M-lazy-1: indexed rootfs did not mount lazily"
                        );
                    }
                    if let Some(n) = lazy_n {
                        kprintln!(
                            "[rust-kernel] M24b: mounted NVMe dynamic rootfs ({} entries from LBA 100, serial \"{}\") in {} Mcyc, {} NVMe reads of {} KiB",
                            n,
                            serial_str,
                            (hal::rng::rdtsc() - t0) / 1_000_000,
                            cmds,
                            win / 1024
                        );
                        kprintln!(
                            "[rust-kernel] M-lazy-1: rootfs lazy index {} entries in {} us, {} NVMe reads, resident {} KiB",
                            n,
                            clock::tsc_to_ns(hal::rng::rdtsc() - t0) / 1_000,
                            cmds,
                            lazyfs::resident_bytes() / 1024
                        );
                        dyn_vfs_opt = Some(image_lower_layer(dvfs));
                    } else if let Ok(n) = tarfs::mount_tar_from_nvme(
                        |lba, sec| {
                            if !window.contains(lba, 1) {
                                return Err("rootfs: outside scan window");
                            }
                            let base = lba - (lba - window.start) % win_sectors;
                            if !window.contains(base, win_sectors) {
                                return ctrl.read_sector(lba, sec);
                            }
                            if cached != Some(base) {
                                cmds += 1;
                                let ok = if win > 4096 {
                                    ctrl.read_pages(base, &mut cache).is_ok()
                                } else {
                                    let page: &mut [u8; 4096] =
                                        (&mut cache[..4096]).try_into().unwrap();
                                    ctrl.read_page(base, page).is_ok()
                                };
                                if !ok {
                                    cached = None;
                                    return ctrl.read_sector(lba, sec);
                                }
                                cached = Some(base);
                            }
                            let offset = (lba - base) as usize * 512;
                            sec.copy_from_slice(&cache[offset..offset + 512]);
                            Ok(())
                        },
                        100,
                        max_tar_sectors,
                        &mut dvfs,
                    ) {
                        kprintln!(
                            "[rust-kernel] M24b: mounted NVMe dynamic rootfs ({} entries from LBA 100, serial \"{}\") in {} Mcyc, {} NVMe reads of {} KiB",
                            n,
                            serial_str,
                            (hal::rng::rdtsc() - t0) / 1_000_000,
                            cmds,
                            win / 1024
                        );
                        dyn_vfs_opt = Some(image_lower_layer(dvfs));
                    } else {
                        kprintln!("[rust-kernel] M24b FAILED: LBA 100 rootfs tar did not mount");
                        assert!(serial_str != "rustkernel", "M24b: rootfs mount failed");
                    }
                    if irq_live {
                        hal::trap::stop_preempt_timer();
                    }
                    ctrl.set_irq_wait(false);
                    nvme_irq_marker(irq_live, irq_before, nv_before, serial_str);
                    if lazy_n.is_some() {
                        // The controller now backs every lazy inode (polled
                        // waits: page-ins run in syscall context).
                        lazyfs::set_backend(lazyfs::Backend {
                            read: alloc::boxed::Box::new(move |lba, buf: &mut [u8]| {
                                if !buf.len().is_multiple_of(4096)
                                    || buf.is_empty()
                                    || !window.contains(lba, (buf.len() / 512) as u64)
                                {
                                    return Err("lazyfs: read outside rootfs window");
                                }
                                if buf.len() > 4096 {
                                    ctrl.read_pages(lba, buf)
                                } else {
                                    let page: &mut [u8; 4096] = buf
                                        .get_mut(..4096)
                                        .and_then(|b| b.try_into().ok())
                                        .ok_or("lazyfs: short buffer")?;
                                    ctrl.read_page(lba, page)
                                }
                            }),
                            max: win,
                        });
                    }
                }
            }
            assert!(!serial_str.is_empty(), "expected non-empty NVMe serial");
        }
        if hal::e1000::is_e1000(dev) {
            e1000_external_http_test(dev);
        }
        if let Some(ena) = hal::ena::probe(dev) {
            kprintln!(
                "[rust-kernel] AWS ENA NIC ok: v{}.{}, BAR0={:#x}, caps={:#x}",
                ena.version_major,
                ena.version_minor,
                ena.bar0,
                ena.caps,
            );
            match smol_net::EnaNic::init_live(ena) {
                Ok(nic) => {
                    stats::verdict(stats::Verdict::EnaInitOk);
                    kprintln!(
                        "[rust-kernel] M42 ok: AWS ENA live Admin Queues + TX/RX CQ/SQ initialized (tx_pkts={})",
                        nic.tx_packets()
                    );
                    let mut nic = nic;
                    let lease = ena_external_http_test(&mut nic);
                    if ena_stale_dma_test(&mut nic)
                        && let Some((cfg, dns)) = lease
                    {
                        ena_attach_external(nic, cfg, dns);
                    }
                }
                Err(e) => {
                    stats::verdict(stats::Verdict::EnaInitFailed);
                    let (att, n, msix) = hal::ena::cq_attempts();
                    kprintln!(
                        "[rust-kernel] ENA init FAILED: {} (last admin failure opcode/status/feature={:?}, supported_features={:#x}, msix_table={}, cq attempts (irq<<4|vec, status, ext)={:?})",
                        e,
                        hal::ena::last_admin_failure(),
                        hal::ena::supported_features(),
                        msix,
                        &att[..n]
                    );
                    kprintln!(
                        "[rust-kernel] ENA bring-up diag (aenq, host_attr, maxq_ext status, maxq_ext dwords)={:x?}",
                        hal::ena::bringup_diag()
                    );
                }
            }
        }
    }
    assert!(nvme_found, "expected at least 1 NVMe controller");
    cost_profile_report();

    // Snapshot CSPRNG fork re-seed self-test.
    let parent_rng = rng::SandboxRng::from_hardware();
    let mut forked_rng = parent_rng.fork();
    assert_ne!(
        parent_rng.fork().fork_epoch(),
        parent_rng.fork_epoch(),
        "forked RNG must advance its epoch"
    );
    assert_ne!(
        parent_rng.freeze().thaw().next_u64(),
        forked_rng.next_u64(),
        "forked RNG must diverge after reseed_on_fork"
    );
    kprintln!("[rust-kernel] CSPRNG fork re-seed ok");

    // 4-level paging init + high-half map/translate/R-W/unmap/W^X self-test.
    let pml4 = hal::paging::init();
    hal::paging::selftest().expect("4-level paging selftest failed");
    kprintln!("[rust-kernel] 4-level paging ok: PML4 @ {pml4:#x} (W^X enforced)");
    // vDSO + vvar clock page (mapped into every exec; AT_SYSINFO_EHDR).
    linux_abi::init_vdso();
    // CLOCK_REALTIME: seed from the CMOS RTC (century register 0x32).
    match linux_abi::rtc_unix_seconds() {
        Some(secs) => {
            linux_abi::seed_realtime(secs * 1_000_000_000);
            kprintln!("[clock] realtime seeded from rtc unix={}", secs);
        }
        None => kprintln!("[clock] rtc unavailable; realtime=monotonic"),
    }
    #[cfg(feature = "stack-guard-test-boot")]
    {
        kprintln!("[stack-guard-test] overflowing the BSP boot stack");
        let _ = boot_stack_overflow(u64::MAX);
    }
    #[cfg(all(feature = "stack-guard-test", not(feature = "stack-guard-test-boot")))]
    {
        kprintln!("[stack-guard-test] overflowing the depth-0 syscall stack");
        hal::syscall::overflow_syscall_stack_for_test();
    }

    const SELF_TEST: tenant_ledger::SessionKind = tenant_ledger::SessionKind::KernelSelfTest;
    // M2+M3: Install a sandboxed ProcessContext with CoW VFS and run Ring 3 Linux ELF64.
    let mut vfs = vfs::CowVfs::new(4 * 1024 * 1024);
    vfs.write_file("/workspace", "hello.txt", b"snapshot-native-vfs")
        .expect("seed vfs");
    let snap = vfs.snapshot();
    linux_abi::set_current_process_kind(SELF_TEST, linux_abi::ProcessContext::new(1, vfs));

    let elf_bytes = elf::build_selftest_elf64();
    let loaded = elf::load_elf64(&elf_bytes).expect("ELF64 load failed");
    kprintln!(
        "[rust-kernel] entering Ring 3: entry={:#x} rsp={:#x}",
        loaded.entry_rip,
        loaded.user_rsp
    );
    let exit_code =
        hal::syscall::enter_user_mode(loaded.entry_rip, loaded.user_rsp, linux_abi::handle_syscall);
    elf::unload_elf(loaded);
    let mut proc = linux_abi::take_current_process().expect("process context");
    proc.vfs.rollback(&snap);
    assert_eq!(
        &*proc
            .vfs
            .read_file("/workspace", "hello.txt")
            .expect("read after rollback"),
        b"snapshot-native-vfs"
    );
    kprintln!("[rust-kernel] Ring 3 ELF64 exited cleanly with status {exit_code}");
    assert_eq!(exit_code, 42, "expected Ring 3 ELF64 exit status 42");
    // Its fd slots are charged to the tenant ledger: release them now (kmain
    // never returns, so a live local would hold them for the whole boot).
    drop(proc);

    // M3i: Execute real rustc-compiled x86_64-unknown-linux-musl ELF64 in Ring 3
    // Exercises getrandom(2), CoW VFS openat/write/lseek/read/close, pipe2(2), and brk(2).
    #[cfg(any(target_os = "uefi", target_os = "none"))]
    {
        static USERTEST_ELF: &[u8] = include_bytes!("../../../target/usertest-hello.elf");
        let loaded = elf::load_elf64(USERTEST_ELF).expect("M3i: failed to load usertest ELF64");
        let mut proc_ctx = linux_abi::ProcessContext::new(42, vfs::CowVfs::new(1024 * 1024));
        let snap_before = proc_ctx.vfs.snapshot();
        linux_abi::set_current_process_kind(SELF_TEST, proc_ctx);
        let status = hal::syscall::enter_user_mode(
            loaded.entry_rip,
            loaded.user_rsp,
            linux_abi::handle_syscall,
        );
        elf::unload_elf(loaded);
        assert_eq!(status, 0, "M3i: usertest ELF64 exited with non-zero status");
        let mut proc_after = linux_abi::take_current_process().expect("M3i: missing process");
        assert_eq!(
            &*proc_after
                .vfs
                .read_file("/workspace", "ring3_vfs.txt")
                .expect("M3i: Ring 3 VFS write did not persist"),
            b"ring3-vfs-ok"
        );
        proc_after.vfs.rollback(&snap_before);
        assert!(
            proc_after
                .vfs
                .read_file("/workspace", "ring3_vfs.txt")
                .is_err(),
            "M3i: CoW VFS rollback failed"
        );
        kprintln!(
            "[rust-kernel] M3i ok: real rustc Linux ELF64 passed (status=0) + CoW VFS rollback verified"
        );

        // P0.5: back-to-back Ring 3 syscalls under the NMI storm, so NMIs
        // land inside syscall_entry's swapgs windows (paranoid entry).
        #[cfg(feature = "nmi-user-test")]
        {
            static HAMMER_ELF: &[u8] =
                include_bytes!("../../../target/usertest-syscall-hammer.elf");
            let loaded = elf::load_elf64(HAMMER_ELF).expect("P0.5: hammer ELF");
            linux_abi::set_current_process_kind(SELF_TEST, linux_abi::ProcessContext::new(
                43,
                vfs::CowVfs::new(64 * 1024),
            ));
            let (n0, u0) = hal::trap::nmi_counts();
            let status = hal::syscall::enter_user_mode(
                loaded.entry_rip,
                loaded.user_rsp,
                linux_abi::handle_syscall,
            );
            elf::unload_elf(loaded);
            let _ = linux_abi::take_current_process();
            let (n1, u1) = hal::trap::nmi_counts();
            let (win, at_entry, bad, none) = hal::trap::nmi_gs_counts();
            kprintln!(
                "[rust-kernel] P0.5 NMI hammer: status={status} nmis={} ring3={} gs_window={win} at_syscall_entry={at_entry} gs_bad={bad} gs_none={none}",
                n1 - n0,
                u1 - u0
            );
        }

        // P0.5: user GS.base via arch_prctl, preserved across swapgs pairs,
        // kernel bases refused. Run twice: the second run's initial GS = 0
        // shows a previous task's GS does not leak into a fresh one.
        {
            static GS_ELF: &[u8] = include_bytes!("../../../target/usertest-gs-base.elf");
            for run in 0..2 {
                let loaded = elf::load_elf64(GS_ELF).expect("P0.5: gs ELF");
                linux_abi::set_current_process_kind(SELF_TEST, linux_abi::ProcessContext::new(
                    45,
                    vfs::CowVfs::new(64 * 1024),
                ));
                let status = hal::syscall::enter_user_mode(
                    loaded.entry_rip,
                    loaded.user_rsp,
                    linux_abi::handle_syscall,
                );
                elf::unload_elf(loaded);
                let _ = linux_abi::take_current_process();
                assert_eq!(
                    status, 0,
                    "P0.5: user GS.base step {status} failed (run {run})"
                );
            }
            kprintln!(
                "[rust-kernel] P0.5 user GS ok: ARCH_SET/GET_GS through gs: across 1000 syscalls, kernel bases EPERM, fresh task GS=0 (2 runs)"
            );
        }

        // P0.5 #DB on kernel entry (CVE-2018-8897 class): Ring 3 single-steps
        // into SYSCALL, `mov ss` + SYSCALL, `mov ss` + INT3 and `mov ss` +
        // INT1. The kernel must neither fault nor run on the user's stack.
        {
            let (refused, destroyed) = hal::tlb::destroy_loaded_selftest();
            kprintln!(
                "[rust-kernel] P0.3 destroy of a root loaded on another CPU: refused={refused}, destroyed after unload={destroyed}"
            );
            assert!(refused && destroyed, "P0.3: cross-CPU destroy refusal selftest");
            let (db_ok, db_rsp) = hal::trap::db_ring0_selftest();
            kprintln!(
                "[rust-kernel] P0.5 #DB Ring 0 drop: ok={db_ok} (single-stepped jmp to an entry, taken on IST1 rsp={db_rsp:#x})"
            );
            assert!(db_ok, "P0.5: Ring 0 #DB not dropped on IST1");
            static DB_ELF: &[u8] = include_bytes!("../../../target/usertest-db-entry.elf");
            let loaded = elf::load_elf64(DB_ELF).expect("P0.5: db ELF");
            linux_abi::set_current_process_kind(SELF_TEST, linux_abi::ProcessContext::new(
                46,
                vfs::CowVfs::new(64 * 1024),
            ));
            let (k0, e0) = hal::trap::db_entry_counts();
            let status = hal::syscall::enter_user_mode(
                loaded.entry_rip,
                loaded.user_rsp,
                linux_abi::handle_syscall,
            );
            elf::unload_elf(loaded);
            let _ = linux_abi::take_current_process();
            let (k1, e1) = hal::trap::db_entry_counts();
            kprintln!(
                "[rust-kernel] P0.5 #DB entry: status={status} kernel_db={} entry_db_dropped={}",
                k1 - k0,
                e1 - e0
            );
            assert_eq!(status, 0, "P0.5: #DB entry step {status} failed");
        }

        // P0.5/SMP3: `resume_user` enters Ring 3 at a full register image in
        // an explicit PML4 (the AP scheduler's entry), with plan_sysret's
        // validation: a rejected image must return -EINVAL without entering.
        {
            // A fresh user root (kernel half shared), as the AP scheduler will
            // hand it: the boot root still holds M3i's brk pages.
            let boot_root = hal::paging::active_pml4();
            let pml4 = hal::paging::create_user_pml4().expect("resume_user: pml4");
            hal::paging::switch_pml4(pml4);
            let loaded = elf::load_elf64(USERTEST_ELF).expect("resume_user: ELF");
            linux_abi::set_current_process_kind(SELF_TEST, linux_abi::ProcessContext::new(
                44,
                vfs::CowVfs::new(1024 * 1024),
            ));
            hal::paging::switch_pml4(boot_root);
            let mut regs = hal::syscall::UserRegs {
                rcx: loaded.entry_rip,
                r11: 0x202,
                rsp: loaded.user_rsp,
                ..Default::default()
            };
            let bad = hal::syscall::resume_user(
                &hal::syscall::UserRegs {
                    rcx: u64::MAX,
                    ..regs
                },
                pml4,
                linux_abi::handle_syscall,
            );
            regs.fx_state = hal::syscall::FxState::new();
            let status = hal::syscall::resume_user(&regs, pml4, linux_abi::handle_syscall);
            let switched = hal::paging::active_pml4() == pml4;
            elf::unload_elf(loaded);
            let _ = linux_abi::take_current_process();
            hal::paging::switch_pml4(boot_root);
            hal::paging::destroy_user_pml4(pml4).expect("resume_user: destroy pml4");
            assert!(switched, "resume_user did not load the task's CR3");
            assert_eq!(bad, -22, "resume_user admitted a noncanonical RIP");
            assert_eq!(status, 0, "resume_user: usertest exited non-zero");
            kprintln!(
                "[rust-kernel] P0.5 resume_user ok: full-image Ring 3 entry status=0, bad image -> {bad}"
            );
        }

        // M6b + M15a: Execute a REAL full `std` Rust + musl libc ELF64 binary in Ring 3,
        // seeded with `/workspace/bin/child` so it can test live nested Ring 3 execve + wait4!
        static STD_ELF: &[u8] = include_bytes!("../../../target/usertest-std.elf");
        let std_loaded = elf::load_elf64(STD_ELF).expect("M6b: failed to load std ELF64");
        let mut std_vfs = vfs::CowVfs::new(1024 * 1024);
        std_vfs.mkdir("/workspace", "bin").expect("M15a: mkdir bin");
        std_vfs
            .write_file("/workspace/bin", "child", USERTEST_ELF)
            .expect("M15a: seed /workspace/bin/child");
        let std_proc = linux_abi::ProcessContext::new(43, std_vfs);
        linux_abi::set_current_process_kind(SELF_TEST, std_proc);
        let std_status = hal::syscall::enter_user_mode(
            std_loaded.entry_rip,
            std_loaded.user_rsp,
            linux_abi::handle_syscall,
        );
        elf::unload_elf(std_loaded);
        assert_eq!(std_status, 0, "M6b: std Rust musl ELF64 exited non-zero");
        let std_after = linux_abi::take_current_process().expect("M6b: missing process");
        assert_eq!(
            &*std_after
                .vfs
                .read_file("/workspace", "std_test.txt")
                .expect("M6b: std::fs::write did not persist"),
            b"rust-std-on-rust-kernel"
        );
        kprintln!("[rust-kernel] M6b ok: REAL Rust std + musl libc binary passed in Ring 3!");

        // M13a: Execute real std Rust + musl libc mini-shell script in Ring 3!
        static MINI_SH_ELF: &[u8] = include_bytes!("../../../target/usertest-mini-sh.elf");
        let sh_loaded = elf::load_elf64(MINI_SH_ELF).expect("M13a: failed to load mini_sh ELF64");
        let sh_proc = linux_abi::ProcessContext::new(44, vfs::CowVfs::new(1024 * 1024));
        linux_abi::set_current_process_kind(SELF_TEST, sh_proc);
        let sh_status = hal::syscall::enter_user_mode(
            sh_loaded.entry_rip,
            sh_loaded.user_rsp,
            linux_abi::handle_syscall,
        );
        elf::unload_elf(sh_loaded);
        let _ = linux_abi::take_current_process();
        assert_eq!(sh_status, 0, "M13a: mini_sh exited non-zero");
        kprintln!("[rust-kernel] M13a ok: Ring 3 std Rust mini-shell script passed (status=0)!");

        // M6c: Verify per-process isolated PML4 address spaces
        let kernel_pml4 = hal::paging::active_pml4();
        let pml4_a = hal::paging::create_user_pml4().expect("M6c: create pml4_a");
        let pml4_b = hal::paging::create_user_pml4().expect("M6c: create pml4_b");
        let test_va = 0x0000_0080_0500_0000u64;
        let frame_a = hal::mm::alloc_frame().expect("M6c: alloc frame_a");
        hal::paging::switch_pml4(pml4_a);
        let frame_a_addr = frame_a.addr();
        hal::paging::map_4k(test_va, frame_a, hal::paging::PageFlags::USER_RW)
            .expect("M6c: map in pml4_a");
        assert_eq!(hal::paging::translate(test_va), Some(frame_a_addr));
        hal::paging::switch_pml4(pml4_b);
        assert_eq!(
            hal::paging::translate(test_va),
            None,
            "M6c: pml4_b must not see pml4_a user mappings"
        );
        hal::paging::switch_pml4(kernel_pml4);
        kprintln!(
            "[rust-kernel] M6c ok: per-process isolated PML4 verified ({:#x} vs {:#x})",
            pml4_a,
            pml4_b
        );
        pcid_recycle_probe(kernel_pml4);

        // Side-door refinement: HalMapper pays the model's list prices.
        if let Err(e) = sidedoor_hal::boot_selftest() {
            panic!("sidedoor HalMapper refinement: {}", e);
        }
        kprintln!(
            "[rust-kernel] sidedoor ok: HalMapper refines list prices (1 flush per munmap/mprotect, 0 for deferred unmap until drain)"
        );

        // M9a: Verify clone_user_pml4 isolates parent and child memory for fork()
        hal::paging::switch_pml4(pml4_a);
        hal::uaccess::copy_to_user(test_va, &0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes())
            .expect("M9a: write parent page");
        let pml4_child = hal::paging::clone_user_pml4(pml4_a).expect("M9a: clone_user_pml4");
        hal::paging::switch_pml4(pml4_child);
        let mut child_buf = [0u8; 8];
        hal::uaccess::copy_from_user(test_va, &mut child_buf).expect("M9a: read cloned page");
        assert_eq!(u64::from_le_bytes(child_buf), 0xDEAD_BEEF_CAFE_BABE);
        hal::uaccess::copy_to_user(test_va, &0x1111_2222_3333_4444u64.to_le_bytes())
            .expect("M9a: mutate child page");
        hal::paging::switch_pml4(pml4_a);
        let mut parent_buf = [0u8; 8];
        hal::uaccess::copy_from_user(test_va, &mut parent_buf).expect("M9a: re-read parent page");
        assert_eq!(
            u64::from_le_bytes(parent_buf),
            0xDEAD_BEEF_CAFE_BABE,
            "M9a: child write leaked into parent PML4!"
        );
        // K-b3: munmap of a lazily shared range fails cleanly on OOM. Fork
        // again (the tables are shared), inject a page-table allocation
        // failure, and require -ENOMEM with the page still mapped and
        // intact; then the retry succeeds and unmaps.
        let pml4_fork2 = hal::paging::clone_user_pml4(pml4_a).expect("K-b3: second fork");
        hal::paging::switch_pml4(pml4_fork2);
        // Phase A under OOM fails cleanly too, and changes nothing.
        hal::paging::inject_pt_alloc_failures(64);
        assert_eq!(
            hal::paging::try_prepare_unmap(test_va, 1),
            Err(-12),
            "K-b3: phase A OOM"
        );
        hal::paging::inject_pt_alloc_failures(64);
        let r = hal::paging::try_unmap_owned_range(test_va, 1, |_| {});
        hal::paging::inject_pt_alloc_failures(0);
        assert_eq!(r, Err(-12), "K-b3: munmap under OOM must fail with ENOMEM");
        let mut kb3 = [0u8; 8];
        hal::uaccess::copy_from_user(test_va, &mut kb3).expect("K-b3: page kept after ENOMEM");
        assert_eq!(u64::from_le_bytes(kb3), 0xDEAD_BEEF_CAFE_BABE);
        let r =
            hal::paging::try_protect_range(test_va, 1, hal::paging::PageFlags::USER_RO, |_, _| {});
        assert!(r.is_ok(), "K-b3: protect after injection cleared");
        // Two-phase: after phase A, phase B needs no frame even under OOM.
        // Fork again first so the path is shared once more.
        let pml4_fork3 = hal::paging::clone_user_pml4(pml4_fork2).expect("K-b3: third fork");
        hal::paging::try_prepare_unmap(test_va, 1).expect("K-b3: phase A");
        hal::paging::inject_pt_alloc_failures(64);
        let b = hal::paging::try_unmap_owned_range(test_va, 1, hal::mm::dealloc_frame);
        hal::paging::inject_pt_alloc_failures(0);
        assert_eq!(b, Ok(()), "K-b3: phase B allocated after phase A");
        let _ = hal::paging::destroy_user_pml4(pml4_fork3);
        assert_eq!(
            hal::paging::translate(test_va),
            None,
            "K-b3: retry unmapped"
        );
        hal::paging::switch_pml4(pml4_a);
        let mut kb3p = [0u8; 8];
        hal::uaccess::copy_from_user(test_va, &mut kb3p).expect("K-b3: parent intact");
        assert_eq!(u64::from_le_bytes(kb3p), 0xDEAD_BEEF_CAFE_BABE);
        kprintln!(
            "[rust-kernel] K-b3 ok: munmap/mprotect of a shared table: ENOMEM leaves it mapped, retry succeeds"
        );

        // K-b3 (syscall level): munmap/mprotect ENOMEM leave the VMA list
        // unchanged too, not just the PTEs.
        {
            use hal::syscall::{SyscallAction, SyscallArgs};
            let sys = |p: &mut linux_abi::ProcessContext, nr, a1, a2, a3, a4| {
                let r = p.dispatch(SyscallArgs {
                    nr,
                    a1,
                    a2,
                    a3,
                    a4,
                    a5: u64::MAX,
                    a6: 0,
                });
                match r {
                    SyscallAction::Return(v) => v,
                    _ => panic!("K-b3: unexpected syscall action"),
                }
            };
            let space = hal::paging::create_user_pml4().expect("K-b3: pml4");
            hal::paging::switch_pml4(space);
            let mut p = linux_abi::ProcessContext::new(77, vfs::CowVfs::new(64 * 1024));
            // mmap(NULL, 2 pages, RW, MAP_PRIVATE|MAP_ANONYMOUS)
            let va = sys(&mut p, 9, 0, 0x2000, 3, 0x22);
            assert!(va > 0, "K-b3: mmap {}", va);
            let va = va as u64;
            let f = hal::mm::alloc_frame_charged().ok().expect("K-b3: frame");
            hal::paging::map_4k(va, f, hal::paging::PageFlags::USER_RW).expect("K-b3: map");
            hal::uaccess::copy_to_user(va, &0x5A5Au64.to_le_bytes()).expect("K-b3: write");
            let vmas = |p: &linux_abi::ProcessContext| p.vma_spans(va, va + 0x2000);
            let before = vmas(&p);
            assert!(!before.is_empty(), "K-b3: mmap made a VMA");
            let sibling = hal::paging::clone_user_pml4(space).expect("K-b3: fork");
            hal::paging::inject_pt_alloc_failures(64);
            let un = sys(&mut p, 11, va + 0x1000, 0x1000, 0, 0);
            let pr = sys(&mut p, 10, va, 0x1000, 1, 0);
            hal::paging::inject_pt_alloc_failures(0);
            assert_eq!(un, -12, "K-b3: munmap under OOM");
            assert_eq!(pr, -12, "K-b3: mprotect under OOM");
            assert_eq!(vmas(&p), before, "K-b3: ENOMEM changed the VMA list");
            let mut b = [0u8; 8];
            hal::uaccess::copy_from_user(va, &mut b).expect("K-b3: still mapped");
            assert_eq!(u64::from_le_bytes(b), 0x5A5A);
            assert_eq!(
                sys(&mut p, 11, va + 0x1000, 0x1000, 0, 0),
                0,
                "K-b3: munmap retry"
            );
            assert_ne!(vmas(&p), before, "K-b3: munmap retry split the VMA");
            hal::paging::switch_pml4(kernel_pml4);
            let _ = hal::paging::destroy_user_pml4(sibling);
            drop(p);
            let _ = hal::paging::destroy_user_pml4(space);

            // Two-phase shm zap: ftruncate of a MAP_SHARED file whose
            // mapping sits in fork-shared page tables fails with ENOMEM
            // under a table-frame shortage and changes nothing (file length,
            // mapping); the retry truncates and drops the page.
            let sys6 = |p: &mut linux_abi::ProcessContext, nr, a1, a2, a3, a4, a5, a6| match p
                .dispatch(SyscallArgs {
                    nr,
                    a1,
                    a2,
                    a3,
                    a4,
                    a5,
                    a6,
                }) {
                SyscallAction::Return(v) => v,
                _ => panic!("K-b3: unexpected syscall action"),
            };
            let space = hal::paging::create_user_pml4().expect("K-b3: pml4");
            hal::paging::switch_pml4(space);
            let mut fvfs = vfs::CowVfs::new(64 * 1024);
            fvfs.write_file("/", "f", &[7u8; 8192]).expect("K-b3: file");
            let mut q = linux_abi::ProcessContext::new(78, fvfs);
            let sva = sys(&mut q, 9, 0, 0x1000, 3, 0x22) as u64;
            let f = hal::mm::alloc_frame_charged().ok().expect("K-b3: frame");
            hal::paging::map_4k(sva, f, hal::paging::PageFlags::USER_RW).expect("K-b3: map");
            hal::uaccess::copy_to_user(sva, b"/f\0").expect("K-b3: path");
            let fd = sys(&mut q, 2, sva, 2, 0, 0);
            assert!(fd >= 0, "K-b3: open {}", fd);
            // mmap(NULL, 2 pages, RW, MAP_SHARED, fd, 0)
            let mva = sys6(&mut q, 9, 0, 0x2000, 3, 0x01, fd as u64, 0);
            assert!(mva > 0, "K-b3: shared mmap {}", mva);
            let page = mva as u64 + 0x1000;
            linux_abi::set_current_process_kind(SELF_TEST, q);
            assert!(linux_abi::handle_page_fault(page, 6), "K-b3: shm fault");
            let mut q = linux_abi::take_current_process().expect("K-b3: proc");
            assert!(
                hal::paging::translate(page).is_some(),
                "K-b3: shm page mapped"
            );
            let sibling = hal::paging::clone_user_pml4(space).expect("K-b3: fork");
            hal::paging::inject_pt_alloc_failures(64);
            let r = sys(&mut q, 77, fd as u64, 0, 0, 0);
            hal::paging::inject_pt_alloc_failures(0);
            assert_eq!(r, -12, "K-b3: ftruncate under OOM");
            let len = q.vfs.read_file("/", "f").map(|d| d.len());
            assert_eq!(len.ok(), Some(8192), "K-b3: ENOMEM truncated the file");
            assert!(
                hal::paging::translate(page).is_some(),
                "K-b3: ENOMEM unmapped"
            );
            assert_eq!(
                sys(&mut q, 77, fd as u64, 0, 0, 0),
                0,
                "K-b3: ftruncate retry"
            );
            assert_eq!(
                hal::paging::translate(page),
                None,
                "K-b3: page past EOF still mapped"
            );
            hal::paging::switch_pml4(kernel_pml4);
            let _ = hal::paging::destroy_user_pml4(sibling);
            drop(q);
            let _ = hal::paging::destroy_user_pml4(space);
        }
        kprintln!(
            "[rust-kernel] K-b3 ok: munmap/mprotect/ftruncate ENOMEM leave VMAs, file and mappings unchanged"
        );
        {
            // O(dirty) shared file writeback: of 64 faulted-in pages of a
            // MAP_SHARED file, fsync copies exactly the 2 written ones, a
            // read fault maps read-only, and a store after the writeback
            // re-faults (re-recorded) and reaches the file at the next one.
            let sys6 = |p: &mut linux_abi::ProcessContext, nr, a1, a2, a3, a4, a5, a6| match p
                .dispatch(hal::syscall::SyscallArgs {
                    nr,
                    a1,
                    a2,
                    a3,
                    a4,
                    a5,
                    a6,
                }) {
                hal::syscall::SyscallAction::Return(v) => v,
                _ => panic!("K-b3 wb: unexpected syscall action"),
            };
            let sys = |p: &mut linux_abi::ProcessContext, nr, a1, a2, a3, a4| {
                sys6(p, nr, a1, a2, a3, a4, 0, 0)
            };
            let space = hal::paging::create_user_pml4().expect("K-b3 wb: pml4");
            hal::paging::switch_pml4(space);
            let mut fvfs = vfs::CowVfs::new(1024 * 1024);
            fvfs.write_file("/", "g", &[1u8; 64 * 4096])
                .expect("K-b3 wb: file");
            let mut q = linux_abi::ProcessContext::new(79, fvfs);
            let sva = sys(&mut q, 9, 0, 0x1000, 3, 0x22) as u64;
            let f = hal::mm::alloc_frame_charged().ok().expect("K-b3 wb: frame");
            hal::paging::map_4k(sva, f, hal::paging::PageFlags::USER_RW).expect("K-b3 wb: map");
            hal::uaccess::copy_to_user(sva, b"/g\0").expect("K-b3 wb: path");
            let fd = sys(&mut q, 2, sva, 2, 0, 0);
            assert!(fd >= 0, "K-b3 wb: open {}", fd);
            let mva = sys6(&mut q, 9, 0, 64 * 0x1000, 3, 0x01, fd as u64, 0);
            assert!(mva > 0, "K-b3 wb: shared mmap {}", mva);
            let mva = mva as u64;
            linux_abi::set_current_process_kind(SELF_TEST, q);
            for i in 0..64u64 {
                assert!(
                    linux_abi::handle_page_fault(mva + i * 4096, 4),
                    "K-b3 wb: read fault"
                );
            }
            assert!(
                hal::uaccess::copy_to_user(mva + 5 * 4096, &[9u8]).is_err(),
                "K-b3 wb: read fault mapped a file page writable"
            );
            for i in [5u64, 40] {
                assert!(
                    linux_abi::handle_page_fault(mva + i * 4096, 6),
                    "K-b3 wb: write fault"
                );
                hal::uaccess::copy_to_user(mva + i * 4096, &[9u8]).expect("K-b3 wb: store");
            }
            let mut q = linux_abi::take_current_process().expect("K-b3 wb: proc");
            let c0 = linux_abi::shm_file::wb_pages();
            assert_eq!(sys(&mut q, 74, fd as u64, 0, 0, 0), 0, "K-b3 wb: fsync");
            assert_eq!(
                linux_abi::shm_file::wb_pages() - c0,
                2,
                "K-b3 wb: fsync copied clean pages"
            );
            let d = q.vfs.read_file("/", "g").expect("K-b3 wb: read");
            assert_eq!(
                (d.page(5)[0], d.page(40)[0], d.page(6)[0]),
                (9, 9, 1),
                "K-b3 wb: bytes"
            );
            assert_eq!(
                hal::paging::translate(mva + 5 * 4096),
                None,
                "K-b3 wb: written page still mapped"
            );
            linux_abi::set_current_process_kind(SELF_TEST, q);
            assert!(
                linux_abi::handle_page_fault(mva + 5 * 4096, 6),
                "K-b3 wb: re-fault"
            );
            hal::uaccess::copy_to_user(mva + 5 * 4096 + 1, &[8u8]).expect("K-b3 wb: store 2");
            let mut q = linux_abi::take_current_process().expect("K-b3 wb: proc");
            // Snapshot without a process context: O(dirty), keeps the set.
            let c0 = linux_abi::shm_file::wb_pages();
            let snap = q.vfs.snapshot();
            assert_eq!(
                linux_abi::shm_file::wb_pages() - c0,
                1,
                "K-b3 wb: snapshot cost"
            );
            drop(snap);
            let c0 = linux_abi::shm_file::wb_pages();
            assert_eq!(sys(&mut q, 74, fd as u64, 0, 0, 0), 0, "K-b3 wb: fsync 2");
            assert_eq!(
                linux_abi::shm_file::wb_pages() - c0,
                1,
                "K-b3 wb: second fsync cost"
            );
            let d = q.vfs.read_file("/", "g").expect("K-b3 wb: read 2");
            assert_eq!(d.page(5)[1], 8, "K-b3 wb: store after writeback lost");
            assert_eq!(
                linux_abi::shm_file::wb_pages() - c0,
                1,
                "K-b3 wb: snapshot dropped the dirty record"
            );
            hal::paging::switch_pml4(kernel_pml4);
            drop(q);
            let _ = hal::paging::destroy_user_pml4(space);
        }
        kprintln!(
            "[rust-kernel] K-b3 ok: shared file writeback copies only written pages (2 of 64), later stores kept, snapshot O(dirty)"
        );

        hal::paging::switch_pml4(kernel_pml4);
        kprintln!(
            "[rust-kernel] M9a ok: fork clone_user_pml4 isolation verified ({:#x} -> {:#x})",
            pml4_a,
            pml4_child
        );

        // M8b: Load & execute an ELF64 directly from CoW VFS inside a dedicated isolated PML4
        let mut exec_vfs = vfs::CowVfs::new(1024 * 1024);
        exec_vfs
            .mkdir("/workspace", "bin")
            .expect("M8b: mkdir /workspace/bin");
        exec_vfs
            .write_file("/workspace/bin", "hello", USERTEST_ELF)
            .expect("M8b: write ELF into CoW VFS");
        let vfs_elf = exec_vfs
            .read_file("/workspace/bin", "hello")
            .expect("M8b: read ELF from CoW VFS");
        let exec_pml4 = hal::paging::create_user_pml4().expect("M8b: create isolated PML4");
        hal::paging::switch_pml4(exec_pml4);
        let exec_loaded = elf::load_elf64(&vfs_elf).expect("M8b: load VFS ELF64");
        linux_abi::set_current_process_kind(SELF_TEST, linux_abi::ProcessContext::new(99, exec_vfs));
        let exec_status = hal::syscall::enter_user_mode(
            exec_loaded.entry_rip,
            exec_loaded.user_rsp,
            linux_abi::handle_syscall,
        );
        elf::unload_elf(exec_loaded);
        let _ = linux_abi::take_current_process();
        hal::paging::switch_pml4(kernel_pml4);
        assert_eq!(exec_status, 0, "M8b: VFS-loaded Ring 3 ELF64 failed");
        kprintln!(
            "[rust-kernel] M8b ok: executed ELF64 from CoW VFS in isolated PML4 {:#x} (status=0)",
            exec_pml4
        );

        // Built-in boot self-tests above ran in the kernel domain (marked
        // `KernelSelfTest`, in the boot PML4). From here kmain is the launch
        // tenant's control plane: tenant sessions never run in the kernel
        // domain, so the end-of-boot per-tenant audit covers every one.
        hal::mm::set_current_domain(tenant_ledger::LAUNCH_TENANT);
        // M24b-c / M26a: Boot REAL dynamically linked glibc ELF64 (/bin/rustc --version or /bin/dyn_hello)
        if let Some(mut dyn_vfs) = dyn_vfs_opt {
            #[cfg(feature = "jcode-workload")]
            let mut dyn_vfs = dyn_vfs;
            #[cfg(feature = "jcode-workload")]
            // Diagnosis rootfs (JCODE_PREBUILT) ships no sources: skip the
            // guest build; the scripted 61-jcode-exec run drives the binary.
            if dyn_vfs
                .read_file("/", "/workspace/j/source/Cargo.toml")
                .is_ok()
            {
                linux_abi::sweep_shared_ro();
                // Live shared read-only cache (toolchain pages still mapped
                // by the base layer) is retained by design, not leaked. So it
                // cannot hide a leak, it must fit in the base layer's file
                // bytes and stay stable across a repeated identical build.
                let base_pages = dyn_vfs.delta_bytes() as u64 / 4096;
                let ro_before = linux_abi::shared_ro_frames() as u64;
                let frames_before = hal::mm::frame_stats().0;
                let private_before = frames_before.saturating_sub(ro_before);
                let mut ro_prev = None;
                for round in 0..2 {
                    let (mut built, status) = run_build_fixture_in(
                        dyn_vfs.fork(),
                        130,
                        "/bin/cargo",
                        &[
                            "/bin/cargo",
                            "build",
                            "--offline",
                            "--locked",
                            "--jobs",
                            "1",
                            "--package",
                            "jcode",
                            "--bin",
                            "jcode",
                        ],
                        "/workspace/j/source",
                    );
                    assert_eq!(status, 0, "Jcode build failed");
                    if round == 0 {
                        // The build output lives only in this CoW tree. Run the
                        // staged launcher (subreaper and selected strict flags)
                        // here, before discarding the tree for the leak check.
                        built
                            .vfs
                            .stat_node("/", "/workspace/j-target/debug/jcode")
                            .expect("guest-built worker");
                        // Unlike the later scripted suite, this early boot phase
                        // has no scheduler hook yet. A remote SIGKILL against
                        // a syscall-free shell must be consumed on its CPU.
                        hal::syscall::set_preempt_hook(Some(linux_abi::preempt_hook));
                        hal::trap::start_preempt_timer(hal::trap::lapic_base(), 250_000);
                        for stem in ["61-jcode-exec", "62-jexec-peer"] {
                            let path = alloc::format!("/workspace/acceptance.d/{stem}.run");
                            let spec = match built.vfs.read_file("/", &path) {
                                Ok(bytes) => bytes,
                                Err(vfs::VfsError::NotFound) if stem == "62-jexec-peer" => continue,
                                Err(e) => panic!("missing source workflow {stem}: {e:?}"),
                            };
                            let text = alloc::string::String::from_utf8(spec.to_vec())
                                .expect("UTF-8 workflow spec");
                            let (cwd, argv) =
                                scripted::parse_run(&text).expect("source workflow spec");
                            let (_, status) =
                                run_build_fixture_in(built.vfs.fork(), 131, argv[0], &argv, cwd);
                            assert_eq!(status, 0, "guest-built Jcode {stem} failed");
                            kprintln!("[rust-kernel] scripted acceptance {stem} passed");
                        }
                        hal::trap::stop_preempt_timer();
                        hal::syscall::set_preempt_hook(None);
                        kprintln!(
                            "[rust-kernel] Jcode acceptance: offline build and version smoke test passed"
                        );
                        kprintln!(
                            "[rust-kernel] Jcode acceptance: exec-worker bash/git/rg tool workflow passed"
                        );
                    }
                    // Leak check: once the build tree is dropped and dead
                    // cache reclaimed, the workload hands back what it took.
                    drop(built);
                    linux_abi::sweep_shared_ro();
                    let frames_after = hal::mm::frame_stats().0;
                    let ro_after = linux_abi::shared_ro_frames() as u64;
                    kprintln!(
                        "[rust-kernel] Jcode acceptance: round {round} frames {frames_before} -> {frames_after} after drop+reclaim (shared_ro {ro_before} -> {ro_after}, base layer {base_pages} pages)"
                    );
                    let private_after = frames_after.saturating_sub(ro_after);
                    assert!(
                        private_after <= private_before + JCODE_LEAK_BOUND_FRAMES,
                        "Jcode workload leaked {} non-cache frames",
                        private_after.saturating_sub(private_before)
                    );
                    // A lower-layer (mounted image) base has no delta bytes to
                    // bound by; the round-to-round drift check below still
                    // catches a cache leak.
                    assert!(
                        base_pages == 0 || ro_after <= base_pages + JCODE_LEAK_BOUND_FRAMES,
                        "shared_ro cache {ro_after} exceeds base layer {base_pages} pages"
                    );
                    if let Some(prev) = ro_prev {
                        assert!(
                            ro_after <= prev + JCODE_RO_DRIFT_FRAMES,
                            "shared_ro cache grew across identical builds: {prev} -> {ro_after}"
                        );
                    }
                    ro_prev = Some(ro_after);
                    kprintln!(
                        "[rust-kernel] Jcode acceptance: source teardown round {round} passed"
                    );
                }
            }
            if let Ok(rustc_elf) = dyn_vfs.read_file("/", "/bin/rustc") {
                let dyn_pml4 = hal::paging::create_user_pml4().expect("M26a: create rustc PML4");
                hal::paging::switch_pml4(dyn_pml4);
                let dyn_loaded = elf::load_elf64_with_interp_args(
                    &rustc_elf,
                    &dyn_vfs,
                    "/",
                    &["rustc", "--version"],
                    &["LD_LIBRARY_PATH=/usr/lib", "HOME=/workspace"],
                )
                .expect("M26a: load rustc with PT_INTERP");
                kprintln!(
                    "[rust-kernel] M26a: entering Ring 3 rustc --version @ {:#x} rsp={:#x}",
                    dyn_loaded.entry_rip,
                    dyn_loaded.user_rsp
                );
                linux_abi::set_current_process(linux_abi::ProcessContext::new(101, dyn_vfs));
                let t0 = hal::rng::rdtsc();
                let status = hal::syscall::enter_user_mode(
                    dyn_loaded.entry_rip,
                    dyn_loaded.user_rsp,
                    linux_abi::handle_syscall,
                );
                let dt_ver = hal::rng::rdtsc().wrapping_sub(t0);
                elf::unload_elf(dyn_loaded);
                let mut finished = linux_abi::take_current_process().unwrap();
                hal::paging::switch_pml4(kernel_pml4);
                hal::paging::destroy_user_pml4(dyn_pml4).expect("release address space");
                kprintln!(
                    "[rust-kernel] M26a: rustc --version (cold) exited with status={} ({} cyc)",
                    status,
                    dt_ver
                );
                assert_eq!(status, 0, "M26a: rustc --version exited non-zero");

                // M45: Second tenant running `rustc --version` in a fresh isolated PML4
                // hitting the host-wide zero-copy `SHARED_RO_PAGES` CAS page cache!
                let warm_pml4 =
                    hal::paging::create_user_pml4().expect("M45: create warm rustc PML4");
                hal::paging::switch_pml4(warm_pml4);
                let warm_loaded = elf::load_elf64_with_interp_args(
                    &rustc_elf,
                    &finished.vfs,
                    "/",
                    &["rustc", "--version"],
                    &["LD_LIBRARY_PATH=/usr/lib", "HOME=/workspace"],
                )
                .expect("M45: load warm rustc");
                linux_abi::set_current_process(linux_abi::ProcessContext::new(
                    103,
                    finished.vfs.fork(),
                ));
                let tw0 = hal::rng::rdtsc();
                let wstatus = hal::syscall::enter_user_mode(
                    warm_loaded.entry_rip,
                    warm_loaded.user_rsp,
                    linux_abi::handle_syscall,
                );
                let dt_warm = hal::rng::rdtsc().wrapping_sub(tw0);
                elf::unload_elf(warm_loaded);
                let _ = linux_abi::take_current_process();
                hal::paging::switch_pml4(kernel_pml4);
                hal::paging::destroy_user_pml4(warm_pml4).expect("release address space");
                kprintln!(
                    "[rust-kernel] M45: rustc --version (warm SHARED_RO_PAGES tenant #2) status={} ({} cyc)",
                    wstatus,
                    dt_warm
                );
                assert_eq!(wstatus, 0, "M45: warm rustc --version exited non-zero");

                // M47a: End-to-end REAL rustc compilation inside Ring 3 with true 15-GPR multi-thread switcher!
                let compile_pml4 =
                    hal::paging::create_user_pml4().expect("M47a: create compile PML4");
                hal::paging::switch_pml4(compile_pml4);
                let compile_loaded = elf::load_elf64_with_interp_args(
                    &rustc_elf,
                    &finished.vfs,
                    "/",
                    &[
                        "rustc",
                        "--edition=2024",
                        "--crate-type=lib",
                        "--emit=obj",
                        "-O",
                        "-C",
                        "codegen-units=1",
                        "--sysroot",
                        "/usr",
                        "/workspace/add.rs",
                        "-o",
                        "/workspace/add.o",
                    ],
                    &["LD_LIBRARY_PATH=/usr/lib", "HOME=/workspace"],
                )
                .expect("M47a: load rustc for compilation");
                linux_abi::set_current_process(linux_abi::ProcessContext::new(102, finished.vfs));
                let tc0 = hal::rng::rdtsc();
                let cstatus = hal::syscall::enter_user_mode(
                    compile_loaded.entry_rip,
                    compile_loaded.user_rsp,
                    linux_abi::handle_syscall,
                );
                let dt_comp = hal::rng::rdtsc().wrapping_sub(tc0);
                elf::unload_elf(compile_loaded);
                let mut cproc = linux_abi::take_current_process().unwrap();
                hal::paging::switch_pml4(kernel_pml4);
                hal::paging::destroy_user_pml4(compile_pml4).expect("release address space");
                let obj_len = cproc
                    .vfs
                    .read_file("/", "/workspace/add.o")
                    .map(|b| b.len())
                    .unwrap_or(0);
                kprintln!(
                    "[rust-kernel] M47a: rustc compile add.rs -> add.o ({} B) status={} ({} cyc)",
                    obj_len,
                    cstatus,
                    dt_comp
                );
                assert_eq!(cstatus, 0, "M47a: rustc compile exited non-zero");

                // M52: Compile a FULL `std` Rust crate (HashMap + Vec + String + format! + println!)
                // with unmodified `rustc 1.99.1 -O --emit=obj` inside Ring 3!
                if cproc.vfs.read_file("/", "/workspace/std_bench.rs").is_ok() {
                    let std_pml4 =
                        hal::paging::create_user_pml4().expect("M52: create std compile PML4");
                    hal::paging::switch_pml4(std_pml4);
                    let std_loaded = elf::load_elf64_with_interp_args(
                        &rustc_elf,
                        &cproc.vfs,
                        "/",
                        &[
                            "rustc",
                            "--edition=2024",
                            "--crate-type=lib",
                            "--emit=obj",
                            "-O",
                            "-C",
                            "codegen-units=1",
                            "--sysroot",
                            "/usr",
                            "/workspace/std_bench.rs",
                            "-o",
                            "/workspace/std_bench.o",
                        ],
                        &["LD_LIBRARY_PATH=/usr/lib", "HOME=/workspace"],
                    )
                    .expect("M52: load rustc for std_bench");
                    linux_abi::set_current_process(linux_abi::ProcessContext::new(
                        105,
                        cproc.vfs.fork(),
                    ));
                    let ts0 = hal::rng::rdtsc();
                    let sstatus = hal::syscall::enter_user_mode(
                        std_loaded.entry_rip,
                        std_loaded.user_rsp,
                        linux_abi::handle_syscall,
                    );
                    let dt_std = hal::rng::rdtsc().wrapping_sub(ts0);
                    elf::unload_elf(std_loaded);
                    let sproc = linux_abi::take_current_process().unwrap();
                    hal::paging::switch_pml4(kernel_pml4);
                    hal::paging::destroy_user_pml4(std_pml4).expect("release address space");
                    let sobj_len = sproc
                        .vfs
                        .read_file("/", "/workspace/std_bench.o")
                        .map(|b| b.len())
                        .unwrap_or(0);
                    kprintln!(
                        "[rust-kernel] M52: rustc compile FULL std crate std_bench.rs -> std_bench.o ({} B) status={} ({} cyc)",
                        sobj_len,
                        sstatus,
                        dt_std
                    );
                    assert_eq!(sstatus, 0, "M52: full std Rust compile exited non-zero");
                }

                if cproc.vfs.read_file("/", "/bin/fork_private").is_ok() {
                    let (_, status) = run_build_fixture(
                        cproc.vfs.fork(),
                        109,
                        "/bin/fork_private",
                        &["/bin/fork_private"],
                    );
                    assert_eq!(status, 0, "fork private memory or wait status failed");
                    kprintln!(
                        "[rust-kernel] fork acceptance: child write isolated and status reaped"
                    );
                }
                if cproc.vfs.read_file("/", "/bin/vfork_accept").is_ok() {
                    let (_, status) = run_build_fixture(
                        cproc.vfs.fork(),
                        113,
                        "/bin/vfork_accept",
                        &["/bin/vfork_accept"],
                    );
                    assert_eq!(status, 0, "vfork subprocess/exec/wait acceptance failed");
                    kprintln!(
                        "[rust-kernel] vfork acceptance: exit codes, exec, pipes, posix_spawn, signals, ECHILD passed"
                    );
                }
                if cproc.vfs.read_file("/", "/bin/xstate_accept").is_ok() {
                    let (_, status) = run_build_fixture(
                        cproc.vfs.fork(),
                        114,
                        "/bin/xstate_accept",
                        &["/bin/xstate_accept"],
                    );
                    assert_eq!(status, 0, "XSAVE/AVX state isolation acceptance failed");
                    kprintln!(
                        "[rust-kernel] xstate acceptance: avx={} xsavec={} fork copies YMM, switch preserves it, exec starts at init",
                        hal::xstate::enabled(),
                        hal::xstate::compacted()
                    );
                }
                if cproc.vfs.read_file("/", "/bin/exec_nopie").is_ok() {
                    let (nopie, status) = run_build_fixture(
                        cproc.vfs.fork(),
                        115,
                        "/bin/exec_nopie",
                        &["/bin/exec_nopie"],
                    );
                    assert_eq!(status, 0, "static non-PIE ET_EXEC acceptance failed");
                    cproc.vfs = nopie.vfs;
                    kprintln!(
                        "[rust-kernel] ET_EXEC acceptance: fixed p_vaddr load ok, 0x400000 non-PIE runs"
                    );
                }
                if cproc.vfs.read_file("/", "/bin/syscall_accept").is_ok() {
                    // Preempt Ring 3 every ~1 ms and resume through the full
                    // switch path (CR3, XSAVE, FS.base, all GPRs via iretq).
                    hal::syscall::set_preempt_hook(Some(preempt_self));
                    hal::trap::start_preempt_timer(hal::trap::lapic_base(), 62_500);
                    let ro_before = linux_abi::shared_ro_frames();
                    let (_, status) = run_build_fixture(
                        cproc.vfs.fork(),
                        116,
                        "/bin/syscall_accept",
                        &["/bin/syscall_accept"],
                    );
                    hal::trap::stop_preempt_timer();
                    hal::syscall::set_preempt_hook(None);
                    assert_eq!(status, 0, "toolchain syscall acceptance failed");
                    // mmap_fresh_files_accept maps 65536 pages of dead files:
                    // the auto-sweep keeps the cache within 2x its live set.
                    let ro_after = linux_abi::shared_ro_frames();
                    kprintln!(
                        "[rust-kernel] shared_ro cache {ro_before} -> {ro_after} after fresh-file mmaps"
                    );
                    assert!(
                        ro_after <= 2 * ro_before.max(4096) + 64,
                        "shared_ro cache unbounded: {ro_before} -> {ro_after}"
                    );
                    let n = PREEMPTS.load(core::sync::atomic::Ordering::Relaxed);
                    assert!(n > 0, "timer never preempted Ring 3");
                    kprintln!("[rust-kernel] preemption acceptance: {n} Ring 3 timer switches");
                    kprintln!(
                        "[rust-kernel] syscall acceptance: fsync family, madvise DONTNEED zero-fill, getpgid/getsid, time, linkat"
                    );
                }
                if cproc.vfs.read_file("/", "/bin/curl").is_ok() {
                    // Real curl through AF_INET -> smoltcp -> e1000 -> QEMU
                    // slirp to the host's server (run-qemu-net-curl.sh):
                    // first by address, then by a wildcard-DNS hostname that
                    // glibc resolves over UDP via the lease's DNS server
                    // (provisioned as /etc/resolv.conf, like a DHCP client).
                    let mut vfs = cproc.vfs.fork();
                    if let Some(d) = linux_abi::external_dns() {
                        let _ = vfs.mkdir("/", "/etc");
                        let conf =
                            alloc::format!("nameserver {}.{}.{}.{}\n", d[0], d[1], d[2], d[3]);
                        vfs.write_file("/", "/etc/resolv.conf", conf.as_bytes())
                            .expect("write /etc/resolv.conf");
                    }
                    if vfs.read_file("/", "/bin/net-grant-thaw").is_ok() {
                        let (_, grant_status) = run_fixture_with_egress(
                            vfs.fork(),
                            117,
                            "/bin/net-grant-thaw",
                            &["/bin/net-grant-thaw"],
                            "/workspace",
                            inet::EgressPolicy::only([(17, [10, 0, 2, 2], 18080)]),
                        );
                        assert_eq!(grant_status, 0, "fork/thaw egress authority mismatch");
                    }
                    let (_, denied) = run_build_fixture(
                        vfs.fork(),
                        117,
                        "/bin/curl",
                        &[
                            "/bin/curl",
                            "-sS",
                            "--max-time",
                            "5",
                            "http://10.0.2.2:18080/egress-must-not-arrive",
                        ],
                    );
                    assert_eq!(
                        denied, 7,
                        "default tenant must fail to connect to the live test server"
                    );
                    kprintln!("[rust-kernel] NET egress: default tenant connect denied");
                    for (pid, url) in [
                        (118, "http://10.0.2.2:18080/rust-kernel-net-probe"),
                        (119, "http://10.0.2.2.sslip.io:18080/rust-kernel-net-probe"),
                    ] {
                        let (_, status) = run_fixture_with_egress(
                            vfs.fork(),
                            pid,
                            "/bin/curl",
                            &["/bin/curl", "-sS", "--max-time", "30", url],
                            "/workspace",
                            fixture_egress([10, 0, 2, 2], 18080, pid == 119),
                        );
                        kprintln!("[rust-kernel] NET curl {url} exit status={status}");
                        assert_eq!(status, 0, "guest curl {url} failed");
                    }
                    // Idle with an external socket open: curl waits ~2 s on an
                    // unreachable LAN peer. Interrupt-driven NIC completions
                    // must leave CPU 0 halted (no 1 ms poll deadlines, no
                    // idle busy-spin) for the whole wait. The 4 ms
                    // scheduler tick is armed as in production, so idle
                    // `hlt` is possible and the bound is about wakeups.
                    let (p0, w0, s0) = (
                        linux_abi::nic_poll_arms(),
                        linux_abi::idle_wakes(),
                        linux_abi::idle_spins(),
                    );
                    hal::syscall::set_preempt_hook(Some(linux_abi::preempt_hook));
                    hal::trap::start_preempt_timer(hal::trap::lapic_base(), 250_000);
                    let t0 = crate::clock::tsc_to_ns(hal::rng::rdtsc());
                    let (_, status) = run_fixture_with_egress(
                        cproc.vfs.fork(),
                        120,
                        "/bin/curl",
                        &[
                            "/bin/curl",
                            "-sS",
                            "--max-time",
                            "2",
                            "http://10.0.2.99:18080/",
                        ],
                        "/workspace",
                        fixture_egress([10, 0, 2, 99], 18080, false),
                    );
                    let ms = (crate::clock::tsc_to_ns(hal::rng::rdtsc()) - t0) / 1_000_000;
                    hal::trap::stop_preempt_timer();
                    hal::syscall::set_preempt_hook(None);
                    kprintln!(
                        "[rust-kernel] NET idle: irq_live={} device_irqs={} over {ms} ms with an open socket: nic_1ms_polls={} hlt_wakes={} idle_spins={} (curl status={status})",
                        hal::trap::net_irq_live(),
                        hal::trap::device_irqs(),
                        linux_abi::nic_poll_arms() - p0,
                        linux_abi::idle_wakes() - w0,
                        linux_abi::idle_spins() - s0,
                    );
                }
                if let Ok(url) = cproc.vfs.read_file("/", "/workspace/net-git/url") {
                    // `git clone https://` over the same path (run-qemu-net-git.sh):
                    // DNS name -> UDP resolver, TLS 1.3 in libcurl/OpenSSL,
                    // git-remote-https + index-pack as forked children.
                    let small = |f: &vfs::FileRef| -> alloc::string::String {
                        let mut b = [0u8; 256];
                        let n = f.read_at(0, &mut b);
                        alloc::string::String::from_utf8_lossy(&b[..n])
                            .trim()
                            .into()
                    };
                    let url = small(&url);
                    let mut vfs = cproc.vfs.fork();
                    if let Some(d) = linux_abi::external_dns() {
                        let _ = vfs.mkdir("/", "/etc");
                        let conf =
                            alloc::format!("nameserver {}.{}.{}.{}\n", d[0], d[1], d[2], d[3]);
                        vfs.write_file("/", "/etc/resolv.conf", conf.as_bytes())
                            .expect("write /etc/resolv.conf");
                    }
                    let (proc, status) = run_fixture_with_egress(
                        vfs,
                        121,
                        "/bin/git",
                        &[
                            "/bin/git",
                            "-c",
                            "http.sslCAInfo=/workspace/net-git/ca.pem",
                            "clone",
                            "--quiet",
                            &url,
                            "/workspace/net-git/clone",
                        ],
                        "/workspace",
                        fixture_egress([10, 0, 2, 2], 18443, true),
                    );
                    let nonce = proc
                        .vfs
                        .read_file("/", "/workspace/net-git/clone/nonce.txt")
                        .map(|f| small(&f))
                        .unwrap_or_else(|_| alloc::string::String::from("<missing>"));
                    kprintln!(
                        "[rust-kernel] NET git clone {url} exit status={status} nonce={nonce}"
                    );
                    assert_eq!(status, 0, "guest git clone {url} failed");
                }
                if cproc.vfs.read_file("/", "/bin/memcg_accept").is_ok() {
                    // Launch the tenant under a control-plane quota (the parent
                    // cgroup's memory.max): 64 MiB above current usage.
                    // Measure the base after reclaiming dead page cache (earlier
                    // workloads' dropped files): otherwise it is swept mid-test,
                    // uncharged, and silently widens the tenant's headroom.
                    linux_abi::sweep_shared_ro();
                    let launch = LAUNCH_MEM_QUOTA.load(core::sync::atomic::Ordering::Relaxed);
                    let quota =
                        (crate::linux_abi::memcg_stats().0 + MEMCG_ACCEPT_QUOTA_FRAMES).min(launch);
                    linux_abi::set_memcg_quota(quota);
                    // And a CoW delta inode ceiling memcg_accept fills (ENOSPC).
                    let mut mvfs = cproc.vfs.fork();
                    mvfs.set_max_inodes(MEMCG_ACCEPT_MAX_INODES);
                    let (_, status) = run_build_fixture(
                        mvfs,
                        117,
                        "/bin/memcg_accept",
                        &["/bin/memcg_accept", "--require"],
                    );
                    let (cur, max) = crate::linux_abi::memcg_stats();
                    linux_abi::set_memcg_quota(launch);
                    assert_eq!(status, 0, "cgroup memory.max acceptance failed");
                    assert_eq!(max, quota, "tenant lifted the control-plane memory quota");
                    kprintln!(
                        "[rust-kernel] memcg acceptance: memory.max OOM kill (user fault + uaccess), uncharge (memory.current={} pages)",
                        cur
                    );
                }
                // From here on every Ring 3 workload runs under the
                // preemptive process scheduler (4 ms slices).
                hal::syscall::set_preempt_hook(Some(linux_abi::preempt_hook));
                hal::trap::start_preempt_timer(hal::trap::lapic_base(), 250_000);
                if cproc.vfs.read_file("/", "/bin/sched_probe").is_ok() {
                    linux_abi::user_overlap(true);
                    let (probe, status) = run_build_fixture(
                        cproc.vfs.fork(),
                        117,
                        "/bin/sched_probe",
                        &["/bin/sched_probe"],
                    );
                    assert_eq!(status, 0, "scheduler probe failed");
                    cproc.vfs = probe.vfs;
                    let (preempts, switches) = linux_abi::sched_counters();
                    kprintln!(
                        "[rust-kernel] scheduler acceptance: pingpong/hog/futex passed preempts={preempts} switches={switches} ap_ticks={} overlap={}",
                        hal::trap::ap_ticks(),
                        linux_abi::user_overlap(false)
                    );
                }
                // K-d tickless idle: a tenant asleep for 2 s with nothing
                // else runnable. The BSP masks its timer or arms one one-shot
                // per deadline (Verus `idle_timer_plan`) instead of the 4 ms
                // periodic tick (~500 IRQs over 2 s).
                if cproc.vfs.read_file("/", "/bin/sched_probe").is_ok() {
                    let (irq0, ap0) = (hal::trap::bsp_timer_irqs(), hal::trap::ap_ticks());
                    let (k0, m0, o0) = hal::trap::idle_arms();
                    let t0 = crate::clock::tsc_to_ns(hal::rng::rdtsc());
                    let (_, status) = run_build_fixture(
                        cproc.vfs.fork(),
                        117,
                        "/bin/sched_probe",
                        &["/bin/sched_probe", "idle"],
                    );
                    let ms = (crate::clock::tsc_to_ns(hal::rng::rdtsc()) - t0) / 1_000_000;
                    let irqs = hal::trap::bsp_timer_irqs() - irq0;
                    let ap = hal::trap::ap_ticks() - ap0;
                    let (k1, m1, o1) = hal::trap::idle_arms();
                    kprintln!(
                        "[rust-kernel] K-d tickless idle: bsp_timer_irqs={irqs} ap_ticks={ap} over {ms} ms (periodic tick: ~{}), idle halts masked={} one_shot={} periodic_kept={} (status={status})",
                        ms / 4,
                        m1 - m0,
                        o1 - o0,
                        k1 - k0
                    );
                    assert_eq!(status, 0, "K-d idle probe failed");
                    assert!(ms >= 2000, "idle probe slept only {ms} ms");
                    assert_eq!(k1, k0, "idle kept the periodic tick (LAPIC not calibrated)");
                    assert!(
                        (irqs + ap) * 10 < ms / 4,
                        "K-d: {irqs}+{ap} timer IRQs over {ms} ms idle is periodic work"
                    );
                }
                // No missed kick into tickless idle: a child on an AP
                // FUTEX_WAKEs the BSP-pinned root while the BSP halts with
                // its timer masked, then hogs the AP without syscalls. The
                // run queue's enqueue kick must IPI the BSP at once
                // (modelcheck `kernel_idle_kick`).
                if hal::percpu::online() > 1
                    && hal::percpu::ap_entry_allowed()
                    && cproc.vfs.read_file("/", "/bin/sched_probe").is_ok()
                {
                    let m0 = hal::trap::idle_arms().1;
                    let (_, status) = run_build_fixture(
                        cproc.vfs.fork(),
                        117,
                        "/bin/sched_probe",
                        &["/bin/sched_probe", "xwake"],
                    );
                    kprintln!(
                        "[rust-kernel] idle kick: AP futex wake of the halted BSP root status={status} masked_halts={}",
                        hal::trap::idle_arms().1 - m0
                    );
                    assert_eq!(status, 0, "idle kick: BSP missed the AP's futex wake kick");
                }
                // cgroup v2 cpu.stat / cpu.weight / cgroup.procs / threads,
                // the same binary build-rustc-rootfs.sh runs on host Linux.
                if cproc.vfs.read_file("/", "/bin/cgroup_golden").is_ok() {
                    // THREAD-SMP leases: two threads must really overlap
                    // (CHECK 28: wall well under the CPU they used).
                    let parallel = linux_abi::thread_leases_enabled() && hal::percpu::online() > 1;
                    let argv: &[&str] = if parallel {
                        &["/bin/cgroup_golden", "--require", "--require-parallel"]
                    } else {
                        &["/bin/cgroup_golden", "--require"]
                    };
                    let (_, status) =
                        run_build_fixture(cproc.vfs.fork(), 117, "/bin/cgroup_golden", argv);
                    if parallel {
                        let (taken, faults, in_place) = linux_abi::thread_lease_counts();
                        kprintln!(
                            "[rust-kernel] thread leases: taken={taken} fault_merges={faults} in_place={in_place} miss={:?} golden status={status}",
                            linux_abi::thread_lease_miss()
                        );
                    }
                    assert_eq!(status, 0, "cgroup v2 cpu golden acceptance failed");
                    if parallel {
                        // THREAD-SMP step 4: SIGKILL (running and blocked
                        // owner), exit_group and execve while a sibling
                        // runs leased. A 2 ms Ring 0 delay before each
                        // hand-back keeps the leasing CPU on the root while
                        // the teardown starts, so it must really wait.
                        linux_abi::thread_lease_set_merge_delay(2_000_000);
                        let r0 = linux_abi::thread_lease_reclaimed();
                        let (_, status) = run_build_fixture(
                            cproc.vfs.fork(),
                            117,
                            "/bin/cgroup_golden",
                            &["/bin/cgroup_golden", "--lease-teardown"],
                        );
                        linux_abi::thread_lease_set_merge_delay(0);
                        let reclaimed = linux_abi::thread_lease_reclaimed() - r0;
                        kprintln!(
                            "[rust-kernel] thread lease teardown: kill/exit/exec during lease status={status} reclaimed={reclaimed}"
                        );
                        assert_eq!(status, 0, "lease teardown cases failed");
                        assert!(reclaimed >= 4, "lease teardown: leases were not reclaimed");
                    }
                    kprintln!(
                        "[rust-kernel] cgroup cpu acceptance: cpu.stat billed busy/not idle, cpu.weight, cgroup.procs/threads"
                    );
                }
                // M48b: Run unmodified upstream `cargo --version` in Ring 3!
                if cproc.vfs.read_file("/", "/bin/spawn_probe").is_ok() {
                    let (probe, status) = run_build_fixture(
                        cproc.vfs.fork(),
                        110,
                        "/bin/spawn_probe",
                        &["/bin/spawn_probe"],
                    );
                    assert_eq!(status, 0, "subprocess capture probe failed");
                    cproc.vfs = probe.vfs;
                    kprintln!(
                        "[rust-kernel] spawn acceptance: Command::output cargo --version passed"
                    );
                }
                // `workload-bench`: warm `rustc --version` samples (matches the
                // baselines' rustc_version row; first one is the acceptance run).
                if WORKLOAD_BENCH_REPEATS > 0 {
                    stats::set_summary_label(Some("rustc_version"));
                    for i in 0..=WORKLOAD_BENCH_REPEATS {
                        let (_, st) = bench_sample(|| {
                            run_build_fixture(
                                cproc.vfs.fork(),
                                110,
                                "/bin/rustc",
                                &["/bin/rustc", "--version"],
                            )
                        });
                        if st != 0 {
                            acceptance_fail("rustc --version bench sample", i, st);
                        }
                    }
                    stats::set_summary_label(None);
                }
                if let Ok(argv_file) = cproc.vfs.read_file("/", "/workspace/std-rustc.argv") {
                    let argv_bytes = argv_file.to_vec();
                    let argv_text = core::str::from_utf8(&argv_bytes).expect("UTF-8 compiler argv");
                    let argv: Vec<&str> = argv_text.lines().collect();
                    assert_eq!(argv.first(), Some(&"/bin/rustc"));
                    // `workload-bench`: repeated clean compile+link samples,
                    // each on a fresh CoW fork of the pre-build rootfs.
                    for i in 0..WORKLOAD_BENCH_REPEATS {
                        let (_, st) = bench_sample(|| {
                            run_build_fixture(cproc.vfs.fork(), 111, "/bin/rustc", &argv)
                        });
                        if st != 0 {
                            acceptance_fail("rustc bench sample", i, st);
                        }
                    }
                    let (compiled, status) =
                        run_build_fixture(cproc.vfs.fork(), 111, "/bin/rustc", &argv);
                    assert_eq!(status, 0, "std executable compile/link failed");
                    let executable = compiled
                        .vfs
                        .read_file("/", "/workspace/std_app")
                        .expect("linker must produce std_app")
                        .to_vec();
                    assert!(executable.len() >= 64, "truncated executable");
                    assert_eq!(&executable[..6], b"\x7fELF\x02\x01");
                    assert!(matches!(
                        u16::from_le_bytes([executable[16], executable[17]]),
                        2 | 3
                    ));
                    assert_eq!(u16::from_le_bytes([executable[18], executable[19]]), 62);
                    let (ran, status) = run_build_fixture(
                        compiled.vfs,
                        112,
                        "/workspace/std_app",
                        &["/workspace/std_app"],
                    );
                    assert_eq!(status, 0, "guest-linked std executable failed");
                    let expected = ran
                        .vfs
                        .read_file("/", "/workspace/std-result.expected")
                        .unwrap();
                    let actual = ran
                        .vfs
                        .read_file("/", "/workspace/std-result.txt")
                        .expect("std executable did not write its result");
                    assert_eq!(&*actual, &*expected, "std result mismatch");
                    cproc.vfs = ran.vfs;
                    kprintln!(
                        "[rust-kernel] linked std acceptance: compile + link + run + exact result passed ({} B ELF)",
                        executable.len()
                    );
                }
                if cproc
                    .vfs
                    .read_file("/", "/workspace/cargo-build.argv")
                    .is_ok()
                {
                    for i in 0..WORKLOAD_BENCH_REPEATS {
                        let (_, st) = bench_sample(|| {
                            run_build_fixture_in(
                                cproc.vfs.fork(),
                                120,
                                "/bin/cargo",
                                &[
                                    "/bin/cargo",
                                    "build",
                                    "--offline",
                                    "--locked",
                                    "--jobs",
                                    "1",
                                    "--package",
                                    "cargo-fixture",
                                ],
                                "/workspace/cargo-fixture",
                            )
                        });
                        if st != 0 {
                            acceptance_fail("cargo bench sample", i, st);
                        }
                    }
                    let (mut built, status) = run_build_fixture_in(
                        cproc.vfs.fork(),
                        120,
                        "/bin/cargo",
                        &[
                            "/bin/cargo",
                            "build",
                            "--offline",
                            "--locked",
                            "--jobs",
                            "1",
                            "--package",
                            "cargo-fixture",
                        ],
                        "/workspace/cargo-fixture",
                    );
                    assert_eq!(status, 0, "offline Cargo build failed");
                    let (ran, status) = run_build_fixture_in(
                        built.vfs.fork(),
                        121,
                        "/workspace/cargo-target/debug/cargo-fixture",
                        &["/workspace/cargo-target/debug/cargo-fixture"],
                        "/workspace/cargo-fixture",
                    );
                    assert_eq!(status, 0, "Cargo-built executable failed");
                    let actual = ran
                        .vfs
                        .read_file("/", "/workspace/cargo-result.txt")
                        .expect("Cargo fixture result");
                    let expected = ran
                        .vfs
                        .read_file("/", "/workspace/cargo-result.expected")
                        .unwrap();
                    assert_eq!(&*actual, &*expected);
                    cproc.vfs = ran.vfs;
                    kprintln!(
                        "[rust-kernel] offline Cargo acceptance: path dependency + build.rs + executable + exact result passed"
                    );
                }
                let scripted_passed = scripted::run_all(&mut cproc.vfs, WORKLOAD_BENCH_REPEATS);
                if scripted_passed > 0 {
                    kprintln!(
                        "[rust-kernel] scripted acceptance: {} workload(s) passed",
                        scripted_passed
                    );
                }
                if let Ok(cargo_elf) = cproc.vfs.read_file("/", "/bin/cargo") {
                    let cargo_pml4 =
                        hal::paging::create_user_pml4().expect("M48b: create cargo PML4");
                    hal::paging::switch_pml4(cargo_pml4);
                    let cargo_loaded = elf::load_elf64_with_interp_args(
                        &cargo_elf,
                        &cproc.vfs,
                        "/",
                        &["cargo", "--version"],
                        &["LD_LIBRARY_PATH=/usr/lib", "HOME=/workspace"],
                    )
                    .expect("M48b: load cargo");
                    linux_abi::set_current_process(linux_abi::ProcessContext::new(104, cproc.vfs));
                    let tcg0 = hal::rng::rdtsc();
                    let cg_status = hal::syscall::enter_user_mode(
                        cargo_loaded.entry_rip,
                        cargo_loaded.user_rsp,
                        linux_abi::handle_syscall,
                    );
                    let dt_cg = hal::rng::rdtsc().wrapping_sub(tcg0);
                    elf::unload_elf(cargo_loaded);
                    let _ = linux_abi::take_current_process();
                    hal::paging::switch_pml4(kernel_pml4);
                    hal::paging::destroy_user_pml4(cargo_pml4).expect("release address space");
                    kprintln!(
                        "[rust-kernel] M48b: cargo --version exited with status={} ({} cyc)",
                        cg_status,
                        dt_cg
                    );
                    assert_eq!(cg_status, 0, "M48b: cargo --version exited non-zero");
                }
            } else if cfg!(feature = "memcg-peer-probe")
                && dyn_vfs.read_file("/", "/bin/memcg_peer").is_ok()
            {
                // Keep one peer frame across the victim OOM, independently of
                // the transient AP service and later Ring 3 readback.
                use core::sync::atomic::Ordering::Relaxed;
                use hal::mm;
                let mut dyn_vfs = dyn_vfs;
                let victim = mm::current_domain();
                let peer = 2;
                assert_ne!(peer, victim);
                mm::set_current_domain(peer);
                linux_abi::set_memcg_quota_for(peer, 4096);
                let held = mm::alloc_frame_charged().expect("peer reservation");
                let before = mm::domain_stats(peer);
                assert_eq!(before, (1, 4096));
                let kills = linux_abi::memcg_oom_kills();
                mm::set_current_domain(victim);
                let vk = linux_abi::memcg_oom_kills();
                #[cfg(feature = "memcg-peer-probe")]
                memcg_peer_probe::start(victim, peer, vk);
                let (_, status) = run_build_fixture(
                    dyn_vfs.fork(),
                    121,
                    "/bin/memcg_launch",
                    &["/bin/memcg_launch"],
                );
                #[cfg(feature = "memcg-peer-probe")]
                memcg_peer_probe::finish();
                let vt = hal::percpu::session_tenant();
                assert_eq!(status, 0);
                assert_eq!(linux_abi::memcg_oom_kills(), vk + 1);
                mm::set_current_domain(peer);
                assert_eq!(mm::domain_stats(peer), before);
                assert_eq!(linux_abi::memcg_oom_kills(), kills);
                let victim_after = mm::domain_stats(victim);
                let victim_cycles = stats::domain_cycles(victim);
                assert_ne!(victim_cycles.1, 0);
                let (_, status) =
                    run_build_fixture(dyn_vfs, 122, "/bin/memcg_peer", &["/bin/memcg_peer"]);
                let pt = hal::percpu::session_tenant();
                assert_ne!(pt, vt);
                assert_eq!(status, 0);
                assert_eq!(linux_abi::memcg_oom_kills(), kills);
                assert_eq!(mm::domain_stats(victim), victim_after);
                assert_eq!(stats::domain_cycles(victim), victim_cycles);
                assert_ne!(stats::domain_cycles(peer).1, 0);
                kprintln!("[memcg-peer] victim CPU counters unchanged across peer launch");
                mm::dealloc_frame(held);
                mm::set_current_domain(victim);
                assert_eq!(
                    linux_abi::MEMCG_OOM_KILLS[victim as usize].load(Relaxed),
                    vk + 1
                );
                kprintln!(
                    "[memcg-peer] PASS victim_tenant={vt} domain={victim} peer_tenant={pt} domain={peer} held_frames=1 unchanged_peer_kills={kills}"
                );
            } else if dyn_vfs.read_file("/", "/bin/memcg_launch").is_ok() {
                // scripts/run-qemu-memcg-launch.sh: the tenant cannot lift the
                // firmware (control-plane) memory quota from inside.
                let (_, status) =
                    run_build_fixture(dyn_vfs, 121, "/bin/memcg_launch", &["/bin/memcg_launch"]);
                let (_, max) = crate::linux_abi::memcg_stats();
                kprintln!(
                    "[rust-kernel] memcg_launch status={} charge_limit={}",
                    status,
                    max
                );
                assert_eq!(status, 0, "memcg_launch exited non-zero");
                assert_eq!(
                    max,
                    LAUNCH_MEM_QUOTA.load(core::sync::atomic::Ordering::Relaxed),
                    "tenant changed the control-plane memory quota"
                );
            } else if cfg!(feature = "host-worker-probe")
                && dyn_vfs.read_file("/", "/bin/snap_host_worker").is_ok()
            {
                let (_, status) = run_fixture_as(
                    dyn_vfs,
                    120,
                    "/bin/snap_host_worker",
                    &["/bin/snap_host_worker"],
                    "/workspace",
                    inet::EgressPolicy::only([(6, [10, 0, 2, 100], 18081)]),
                    1,
                );
                assert_eq!(status, 0, "snap_host_worker exited non-zero");
            } else if cfg!(feature = "xboot-principal")
                && dyn_vfs.read_file("/", "/bin/snap_xboot").is_ok()
            {
                // Phase 3d two-boot test (scripts/run-qemu-xboot.sh): export a
                // sealed image on one boot, import + thaw it on the next.
                let (_, status) = run_fixture_as(
                    dyn_vfs,
                    120,
                    "/bin/snap_xboot",
                    &["/bin/snap_xboot"],
                    "/workspace",
                    inet::EgressPolicy::default(),
                    if cfg!(feature = "xboot-peer") { 2 } else { 1 },
                );
                assert_eq!(status, 0, "snap_xboot exited non-zero");
                kprintln!("[rust-kernel] snap_xboot ok");
            } else if let Ok(dyn_elf) = dyn_vfs.read_file("/", "/bin/dyn_hello") {
                if dyn_vfs.read_file("/", "/bin/tenant_hostile").is_ok() {
                    // Two tenants in one boot: a thawed clone (own task, fs
                    // and net namespaces) attacks its freezer; every attempt
                    // must be denied with the Linux errno.
                    let (_, status) = run_build_fixture(
                        dyn_vfs.fork(),
                        123,
                        "/bin/tenant_hostile",
                        &["/bin/tenant_hostile"],
                    );
                    if status != 0 {
                        acceptance_fail("tenant_hostile", 0, status);
                    }
                    kprintln!("[rust-kernel] hostile two-tenant acceptance passed");
                }
                let dyn_pml4 = hal::paging::create_user_pml4().expect("M24b: create dyn PML4");
                hal::paging::switch_pml4(dyn_pml4);
                let dyn_loaded = elf::load_elf64_with_interp(&dyn_elf, &dyn_vfs, "/")
                    .expect("M24b: load_elf64_with_interp");
                kprintln!(
                    "[rust-kernel] M24b: entering Ring 3 ld-linux @ {:#x} rsp={:#x}",
                    dyn_loaded.entry_rip,
                    dyn_loaded.user_rsp
                );
                linux_abi::set_current_process(linux_abi::ProcessContext::new(100, dyn_vfs));
                let dyn_status = hal::syscall::enter_user_mode(
                    dyn_loaded.entry_rip,
                    dyn_loaded.user_rsp,
                    linux_abi::handle_syscall,
                );
                elf::unload_elf(dyn_loaded);
                let _ = linux_abi::take_current_process();
                hal::paging::switch_pml4(kernel_pml4);
                hal::paging::destroy_user_pml4(dyn_pml4).expect("release address space");
                assert_eq!(dyn_status, 0, "M24b: glibc dynamic binary exited non-zero");
                kprintln!(
                    "[rust-kernel] M24b ok: REAL dynamically linked glibc + ld-linux-x86-64.so.2 passed (status=0)!"
                );
                if lazyfs::has_backend() {
                    lazy_pagein_marker();
                }
            }
        }
    }

    // M6d: Safe Ethernet/IPv4/UDP net stack self-test
    let udp_pkt = net::build_udp_frame(
        [0x02, 0, 0, 0, 0, 1],
        [0x02, 0, 0, 0, 0, 2],
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        4000,
        8080,
        b"rust-kernel-net",
    );
    let (_, sport, dport, payload) = net::parse_udp_frame(&udp_pkt).expect("M6d: UDP parse");
    assert_eq!(
        (sport, dport, payload),
        (4000, 8080, b"rust-kernel-net".as_slice())
    );
    kprintln!("[rust-kernel] M6d ok: safe Ethernet/IPv4/UDP framing + RFC 1071 checksum verified");
    smol_net::tcp_roundtrip_selftest().expect("smoltcp TCP roundtrip failed");
    kprintln!(
        "[rust-kernel] smoltcp ok: full RFC TCP 3-way handshake + payload roundtrip verified"
    );
    control_plane::selftest().expect("M32b: HTTP/1.1 control-plane selftest failed");
    kprintln!(
        "[rust-kernel] M32b ok: HTTP/1.1 control-plane (POST /fork over smoltcp TCP) verified"
    );

    // M19b-c: Mount a USTAR tar rootfs into CowVfs and verify file retrieval
    {
        let tar = tarfs::build_ustar(&[
            ("etc/os-release", b"NAME=rust-kernel\n"),
            ("bin/init", b"ok"),
        ]);
        let mut tvfs = vfs::CowVfs::new(64 * 1024);
        let n = tarfs::mount_tar(&mut tvfs, &tar).expect("M19: mount_tar failed");
        assert_eq!(n, 2);
        assert_eq!(
            &*tvfs.read_file("/", "/etc/os-release").unwrap(),
            b"NAME=rust-kernel\n"
        );
        kprintln!("[rust-kernel] M19 ok: USTAR tarfs rootfs mount verified ({n} entries)");
    }

    // Whole-tenant arena bulk teardown self-test (zero leaked physical frames)
    {
        let (before_alloc, _) = hal::mm::frame_stats();
        let mut arenas = arena::ArenaTable::new();
        let t = sched::TenantId(42);
        let a = arenas.create(t, 8, vfs::CowVfs::new(64 * 1024));
        a.vfs_mut()
            .write_file("/workspace", "build.o", &[0xCCu8; 4096])
            .expect("arena VFS write");
        for _ in 0..8 {
            a.alloc_frame().expect("arena alloc_frame");
        }
        assert_eq!(a.alloc_frame(), Err(-arena::ENOMEM));
        let (mid_alloc, _) = hal::mm::frame_stats();
        // 8 arena frames + 1 frame of tmpfs file data for build.o.
        assert_eq!(mid_alloc, before_alloc + 9);
        let stats = arenas.teardown(t).expect("arena teardown");
        assert_eq!(stats.frames_reclaimed, 8);
        assert_eq!(stats.vfs_delta_reclaimed, 4096);
        let (after_alloc, _) = hal::mm::frame_stats();
        assert_eq!(after_alloc, before_alloc);
        kprintln!(
            "[rust-kernel] arena ok: whole-tenant bulk teardown reclaimed {} frames ({} KiB) + {} B VFS delta, 0 leaks",
            stats.frames_reclaimed,
            stats.bytes_reclaimed / 1024,
            stats.vfs_delta_reclaimed
        );
    }

    // M10a: Run RDTSC microbenchmarks
    let (tsc_hz, tsc_src) = hal::rng::tsc_hz();
    kprintln!("[bench] tsc_hz={} source={}", tsc_hz, tsc_src);
    let br = bench::run_all(256);
    kprintln!(
        "[bench] vfs_snap={} cyc/op | vfs_fork={} cyc/op | cas_hit_4k={} cyc/op | proc_fork={} cyc/op",
        br.vfs_snapshot_cycles,
        br.vfs_fork_cycles,
        br.cas_hit_cycles,
        br.proc_fork_cycles
    );
    // Repeated samples (min/median/max cycles per op over 11 runs of 256 ops).
    let mut samples = [br; 11];
    for s in samples.iter_mut() {
        *s = bench::run_all(256);
    }
    for (name, pick) in [
        (
            "vfs_snap",
            (|r: &bench::BenchReport| r.vfs_snapshot_cycles) as fn(&bench::BenchReport) -> u64,
        ),
        ("vfs_fork", |r| r.vfs_fork_cycles),
        ("cas_hit_4k", |r| r.cas_hit_cycles),
        ("proc_fork", |r| r.proc_fork_cycles),
    ] {
        let mut v = samples.map(|r| pick(&r));
        v.sort_unstable();
        kprintln!(
            "[bench] {} n=11x256 min={} median={} max={} cyc/op",
            name,
            v[0],
            v[5],
            v[10]
        );
    }

    stats::print_summary();
    stats::print_verdicts();
    let pids_bad = linux_abi::PIDS_AUDIT_MISMATCH.load(core::sync::atomic::Ordering::Relaxed);
    kprintln!("[rust-kernel] P3.2 pids teardown audit: {pids_bad} mismatched sessions");
    assert_eq!(pids_bad, 0, "pids charge leaked or double-released");
    let kobjs = linux_abi::KOBJS.used();
    kprintln!(
        "[rust-kernel] P1 tenant destruction: {kobjs} kernel objects still charged after every session ended"
    );
    assert_eq!(kobjs, 0, "kernel-object charge survived tenant teardown");
    let fds = linux_abi::FDS.used();
    kprintln!(
        "[rust-kernel] P1 tenant destruction: {fds} fd slots still charged after every session ended"
    );
    assert_eq!(fds, 0, "fd-slot charge survived tenant teardown");
    // Per-tenant attribution: after every session ended, no tenant (charge
    // domain) still holds a frame, mount or DMA grant.
    let mut tenant_left = 0usize;
    // Dead shared page cache is reclaimable, not held: drop it first.
    linux_abi::sweep_shared_ro();
    // Tenant domains only: DEFAULT_DOMAIN is the kernel/boot domain.
    for d in tenant_ledger::tenant_domains() {
        let frames = hal::mm::domain_stats(d).0;
        if frames != 0 {
            kprintln!("[rust-kernel] P1 tenant destruction: tenant {d} still holds {frames} frames");
            // Strict in every build, `cost` included: the rustc-rootfs
            // `syscall_accept` fixture munmaps PROT_NONE pages, whose frames
            // `reclaim_leaf` once leaked (charged to the launch tenant).
            tenant_left += 1;
        }
    }
    for (t, [mounts, dma]) in tenant_ledger::TENANTS_LEDGER.residue() {
        kprintln!(
            "[rust-kernel] P1 tenant destruction: tenant {t} still holds {mounts} mounts, {dma} DMA grants"
        );
        tenant_left += 1;
    }
    kprintln!("[rust-kernel] P1 tenant destruction: {tenant_left} tenants with residue (frames/mounts/DMA)");
    assert_eq!(tenant_left, 0, "per-tenant resource survived tenant destroy");
    // P0.3 teardown: no destroy_user_pml4 was refused for a root another
    // CPU still had loaded (the boot selftest's deliberate one excepted).
    let refused = hal::paging::destroy_refused_loaded() - hal::tlb::destroy_selftest_refusals();
    kprintln!(
        "[rust-kernel] P0.3 teardown: {refused} address-space destroys refused (root loaded on another CPU)"
    );
    assert_eq!(refused, 0, "destroy_user_pml4 refused a root another CPU had loaded");
    let (nmis, user_nmis) = hal::trap::nmi_counts();
    kprintln!("[rust-kernel] P0.5 NMI totals: {nmis} taken, {user_nmis} in Ring 3");
    let (win, at_entry, bad, none) = hal::trap::nmi_gs_counts();
    kprintln!(
        "[rust-kernel] P0.5 NMI paranoid GS: window={win} at_syscall_entry={at_entry} bad={bad} none={none}"
    );
    kprintln!("[rust-kernel] M1+M2+M3a-i self-tests passed; exiting QEMU cleanly");
    hal::exit_qemu(0x10)
}

/// CPU the AP Ring 3 probe job is posted to (`usize::MAX` = none).
static AP_PROBE_CPU: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(usize::MAX);
/// User root the probe runs in.
static AP_PROBE_ROOT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Tenant the AP probe job is dispatched as (`NO_TENANT` = session tenant).
static AP_PROBE_TENANT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Owner of the probing AP's core seen from inside its first syscall.
static AP_PROBE_OWNER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Exit status of the last AP probe run.
static AP_PROBE_STATUS: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);
/// Syscalls the probe saw, and how many arrived on a CPU other than the target.
static AP_PROBE_SYSCALLS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static AP_PROBE_WRONG_CPU: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Minimal handler for the AP probe ELF (getpid, write, exit_group). It never
/// touches `linux_abi` global process state; it only checks which CPU the
/// syscall entered on.
/// PCID-recycle gate (`hal::pcid_reuse`, `lemma_no_cross_address_space_hit`):
/// address space A caches a user translation under its PCID, is destroyed
/// (PCID released), and a fresh address space B that is handed the same PCID
/// maps the same VA to another frame. B must read its own frame: a stale
/// TLB entry surviving the reuse (no pending flush before the NOFLUSH load)
/// would return A's data.
fn pcid_recycle_probe(kernel_pml4: u64) {
    const VA: u64 = 0x0000_0080_0600_0000;
    let mut reused = 0u32;
    let mut tries = 0u32;
    let mut held = alloc::vec::Vec::new();
    while reused < 8 && tries < 64 {
        tries += 1;
        let a = hal::paging::create_user_pml4().expect("pcid-recycle: pml4 a");
        let Some(pa) = hal::paging::root_pcid(a) else {
            let _ = hal::paging::destroy_user_pml4(a);
            kprintln!("[rust-kernel] pcid-recycle skipped: CR4.PCIDE off");
            return;
        };
        hal::paging::switch_pml4(a);
        let fa = hal::mm::alloc_frame().expect("pcid-recycle: frame a");
        let a_pfn = fa.addr();
        hal::paging::map_4k(VA, fa, hal::paging::PageFlags::USER_RW).expect("pcid-recycle: map a");
        hal::uaccess::copy_to_user(VA, &(0xA000 + tries as u64).to_le_bytes())
            .expect("pcid-recycle: write a");
        let mut buf = [0u8; 8];
        hal::uaccess::copy_from_user(VA, &mut buf).expect("pcid-recycle: read a");
        assert_eq!(u64::from_le_bytes(buf), 0xA000 + tries as u64);
        // Allocate while A is still live and seed via the physical owner, not
        // through VA: otherwise a stale translation could echo our own write.
        let fb = hal::mm::alloc_frame()
            .expect("pcid-recycle: frame b")
            .into_shm()
            .expect("pcid-recycle: owner b");
        assert_ne!(a_pfn, fb.addr());
        fb.write_page(0, &(0xB000 + tries as u64).to_le_bytes())
            .expect("pcid-recycle: seed b");
        hal::paging::switch_pml4(kernel_pml4);
        hal::paging::destroy_user_pml4(a).expect("pcid-recycle: destroy a");
        let b = hal::paging::create_user_pml4().expect("pcid-recycle: pml4 b");
        if hal::paging::root_pcid(b) != Some(pa) {
            fb.release();
            held.push(b);
            continue;
        }
        hal::paging::switch_pml4(b);
        hal::paging::map_4k_shm(VA, &fb, hal::paging::PageFlags::USER_RO)
            .expect("pcid-recycle: map seeded b");
        fb.release();
        hal::paging::switch_pml4(kernel_pml4);
        hal::paging::switch_pml4(b);
        hal::uaccess::copy_from_user(VA, &mut buf).expect("pcid-recycle: read b");
        assert_eq!(
            u64::from_le_bytes(buf),
            0xB000 + tries as u64,
            "pcid-recycle: stale TLB entry of the previous PCID owner"
        );
        hal::paging::switch_pml4(kernel_pml4);
        hal::paging::destroy_user_pml4(b).expect("pcid-recycle: destroy b");
        reused += 1;
    }
    for b in held {
        let _ = hal::paging::destroy_user_pml4(b);
    }
    assert!(
        reused > 0,
        "pcid-recycle: no PCID was ever reissued in {} tries",
        tries
    );
    kprintln!(
        "[rust-kernel] pcid-recycle ok: {} reissued PCIDs read only their new owner's frame ({} tries)",
        reused,
        tries
    );
}

fn ap_probe_syscall(a: hal::syscall::SyscallArgs) -> hal::syscall::SyscallAction {
    use core::sync::atomic::Ordering;
    AP_PROBE_SYSCALLS.fetch_add(1, Ordering::AcqRel);
    let _ = AP_PROBE_OWNER.compare_exchange(
        0,
        hal::percpu::core_owner_of(hal::percpu::cpu_id()),
        Ordering::AcqRel,
        Ordering::Acquire,
    );
    if hal::percpu::cpu_id() != AP_PROBE_CPU.load(Ordering::Acquire) {
        AP_PROBE_WRONG_CPU.fetch_add(1, Ordering::AcqRel);
    }
    match a.nr {
        39 => hal::syscall::SyscallAction::Return(hal::percpu::cpu_id() as i64),
        1 => hal::syscall::SyscallAction::Return(a.a3 as i64),
        60 | 231 => hal::syscall::SyscallAction::Exit(a.a1 as i32),
        _ => hal::syscall::SyscallAction::Return(-38), // ENOSYS
    }
}

/// AP idle hook: run the posted probe job if it targets this CPU.
fn ap_probe_hook() {
    use core::sync::atomic::Ordering;
    let me = hal::percpu::cpu_id();
    if AP_PROBE_CPU.load(Ordering::Acquire) != me {
        return;
    }
    let elf_bytes = elf::build_selftest_elf64();
    // Run in a fresh user root the BSP built from its own kernel half (the
    // AP's boot root still has the low identity map), as a dispatched task
    // would.
    let root = AP_PROBE_ROOT.load(Ordering::Acquire);
    let old = hal::paging::active_pml4();
    hal::paging::switch_pml4(root);
    // Dispatch as the job's tenant, as the scheduler does for a task.
    hal::percpu::set_cpu_tenant(AP_PROBE_TENANT.load(Ordering::Acquire));
    let status = match elf::load_elf64(&elf_bytes) {
        Ok(loaded) => {
            let s =
                hal::syscall::enter_user_mode(loaded.entry_rip, loaded.user_rsp, ap_probe_syscall);
            elf::unload_elf(loaded);
            s as i64
        }
        Err(e) => {
            kprintln!("[rust-kernel] P0.5 AP Ring 3: ELF load failed on CPU {me}: {e}");
            -8 // ENOEXEC
        }
    };
    hal::percpu::set_cpu_tenant(hal::percpu::NO_TENANT);
    hal::paging::switch_pml4(old);
    AP_PROBE_STATUS.store(status, Ordering::Release);
    AP_PROBE_CPU.store(usize::MAX, Ordering::Release);
}

/// P0.5: open the AP Ring 3 gate and run a Ring 3 ELF on every AP in turn,
/// with every syscall checked to enter on that AP's own per-CPU state.
fn ap_ring3_probe(online: usize) {
    use core::sync::atomic::Ordering;
    if online < 2 {
        return;
    }
    hal::percpu::set_ap_idle_hook(ap_probe_hook);
    assert!(hal::percpu::allow_ap_entry(), "AP entry gate did not open");
    let mut spins = 0u64;
    while hal::syscall::ap_armed_count() < online - 1 && spins < 50_000_000 {
        core::hint::spin_loop();
        spins += 1;
    }
    let armed = hal::syscall::ap_armed_count();
    let mut ran = 0;
    for cpu in 1..online {
        AP_PROBE_STATUS.store(i64::MIN, Ordering::Release);
        let root = hal::paging::create_user_pml4().expect("AP probe user root");
        AP_PROBE_ROOT.store(root, Ordering::Release);
        AP_PROBE_CPU.store(cpu, Ordering::Release);
        hal::percpu::send_resched_ipi(cpu);
        let mut spins = 0u64;
        while AP_PROBE_CPU.load(Ordering::Acquire) == cpu && spins < 100_000_000 {
            // The BSP runs with IF clear here; keep answering the AP's
            // TLB shootdowns (ELF unmap) so neither side stalls.
            hal::tlb::service_pending();
            core::hint::spin_loop();
            spins += 1;
        }
        let st = AP_PROBE_STATUS.load(Ordering::Acquire);
        AP_PROBE_CPU.store(usize::MAX, Ordering::Release);
        hal::paging::destroy_user_pml4(root).expect("AP probe root teardown");
        assert_eq!(st, 42, "AP {cpu} Ring 3 probe exit status");
        ran += 1;
    }
    let calls = AP_PROBE_SYSCALLS.load(Ordering::Acquire);
    let wrong = AP_PROBE_WRONG_CPU.load(Ordering::Acquire);
    assert_eq!(wrong, 0, "AP probe syscall entered on the wrong CPU");
    kprintln!(
        "[rust-kernel] P0.5 AP Ring 3: gate open, {armed}/{} APs armed, user ELF exited 42 on {ran}/{} APs ({calls} syscalls, {wrong} on wrong CPU)",
        online - 1,
        online - 1
    );
    core_sched_probe(online);
    core_sched_concurrent_probe(online);
}

/// P1.4 multi-tenant: the gate claims for the dispatched task's tenant
/// (`hal::percpu::set_cpu_tenant`), not the global session, so tenant A on
/// CPU 0's core and tenant B on another core run Ring 3 at the same time
/// while the session names a third tenant.
fn core_sched_concurrent_probe(online: usize) {
    use core::sync::atomic::Ordering;
    let Some(far) = (1..online).find(|&c| hal::percpu::core_slot(c) != hal::percpu::core_slot(0))
    else {
        kprintln!(
            "[rust-kernel] P1.4 core-sched concurrent: one core only ({online} CPUs), skipped"
        );
        return;
    };
    let a = hal::percpu::begin_session();
    let b = hal::percpu::begin_session();
    let c = hal::percpu::begin_session(); // session tenant: neither A nor B
    hal::percpu::set_cpu_tenant(a);
    let gate = hal::percpu::ring3_enter(); // CPU 0's core now held for A
    assert_eq!(gate.tenant(), a, "gate ignored the dispatched tenant");
    AP_PROBE_OWNER.store(0, Ordering::Release);
    AP_PROBE_TENANT.store(b, Ordering::Release);
    AP_PROBE_STATUS.store(i64::MIN, Ordering::Release);
    let root = hal::paging::create_user_pml4().expect("concurrent probe root");
    AP_PROBE_ROOT.store(root, Ordering::Release);
    AP_PROBE_CPU.store(far, Ordering::Release);
    hal::percpu::send_resched_ipi(far);
    let mut spins = 0u64;
    while AP_PROBE_CPU.load(Ordering::Acquire) == far && spins < 200_000_000 {
        hal::tlb::service_pending();
        assert_eq!(
            hal::percpu::core_owner_of(0),
            a,
            "CPU 0 lost its claim for A"
        );
        core::hint::spin_loop();
        spins += 1;
    }
    let st = AP_PROBE_STATUS.load(Ordering::Acquire);
    let owner_far = AP_PROBE_OWNER.load(Ordering::Acquire);
    let owner_0 = hal::percpu::core_owner_of(0);
    AP_PROBE_CPU.store(usize::MAX, Ordering::Release);
    AP_PROBE_TENANT.store(hal::percpu::NO_TENANT, Ordering::Release);
    hal::percpu::ring3_exit();
    hal::percpu::set_cpu_tenant(hal::percpu::NO_TENANT);
    hal::paging::destroy_user_pml4(root).expect("concurrent probe root teardown");
    assert_eq!(st, 42, "tenant B on CPU {far} while A held CPU 0's core");
    assert_eq!(
        owner_far, b,
        "CPU {far} ran Ring 3 under a claim for another tenant"
    );
    assert_eq!(owner_0, a);
    let leaked = (0..online)
        .filter(|&x| hal::percpu::core_owner_of(x) != hal::percpu::NO_TENANT)
        .count();
    assert_eq!(leaked, 0, "core claims leaked");
    kprintln!(
        "[rust-kernel] P1.4 core-sched concurrent: tenant {a} held CPU 0's core while tenant {b} ran Ring 3 on CPU {far} (session tenant {c}; owners {owner_0}/{owner_far}, leaked claims=0)"
    );
}

/// P1.4 core scheduling on real SMT siblings: while the BSP holds its core
/// for tenant A, its sibling AP must not start tenant B's Ring 3 code; it
/// runs as soon as the BSP leaves. Needs `-smp N,threads=2`.
fn core_sched_probe(online: usize) {
    use core::sync::atomic::Ordering;
    let Some(sib) = (1..online).find(|&c| hal::percpu::core_slot(c) == hal::percpu::core_slot(0))
    else {
        kprintln!(
            "[rust-kernel] P1.4 core-sched: no SMT sibling of CPU 0 ({online} CPUs), skipped"
        );
        return;
    };
    let waits0 = hal::percpu::core_waits();
    let a = hal::percpu::begin_session();
    let _gate = hal::percpu::ring3_enter(); // BSP now holds its core for A
    let b = hal::percpu::begin_session();
    AP_PROBE_STATUS.store(i64::MIN, Ordering::Release);
    let root = hal::paging::create_user_pml4().expect("core-sched probe root");
    AP_PROBE_ROOT.store(root, Ordering::Release);
    AP_PROBE_CPU.store(sib, Ordering::Release);
    hal::percpu::send_resched_ipi(sib);
    let mut held_spins = 0u64;
    while held_spins < 20_000_000 {
        hal::tlb::service_pending();
        assert_eq!(
            AP_PROBE_STATUS.load(Ordering::Acquire),
            i64::MIN,
            "tenant B ran on CPU {sib} while its sibling CPU 0 held tenant A"
        );
        assert_eq!(hal::percpu::core_owner_of(sib), a);
        held_spins += 1;
    }
    let blocked = AP_PROBE_CPU.load(Ordering::Acquire) == sib;
    hal::percpu::ring3_exit(); // release: B may now run on the core
    let mut spins = 0u64;
    while AP_PROBE_CPU.load(Ordering::Acquire) == sib && spins < 200_000_000 {
        hal::tlb::service_pending();
        core::hint::spin_loop();
        spins += 1;
    }
    let st = AP_PROBE_STATUS.load(Ordering::Acquire);
    AP_PROBE_CPU.store(usize::MAX, Ordering::Release);
    hal::paging::destroy_user_pml4(root).expect("core-sched probe root teardown");
    assert_eq!(st, 42, "tenant B on CPU {sib} after release");
    let waited = hal::percpu::core_waits() - waits0;
    assert!(blocked && waited >= 1, "sibling never waited for the core");
    let leaked = (0..online)
        .filter(|&c| hal::percpu::core_owner_of(c) != hal::percpu::NO_TENANT)
        .count();
    assert_eq!(leaked, 0, "core claims leaked");
    kprintln!(
        "[rust-kernel] P1.4 core-sched: CPU 0 + sibling CPU {sib} ({} threads/core): tenant {b} held off while tenant {a} owned the core, ran after release (waits={waited}, leaked claims=0)",
        hal::percpu::smt_siblings(0)
    );
}

/// Metal diagnostic: MTRR/PAT state, the effective memory type of kernel
/// text, heap and a user frame, and kernel heap copy bandwidth.
fn report_memtypes() {
    let m = hal::memtype::read();
    kprintln!(
        "[rust-kernel] build profile: {}",
        if cfg!(debug_assertions) {
            "dev (UNOPTIMIZED, not for benchmarks)"
        } else {
            "release"
        }
    );
    kprintln!(
        "[memtype] cr0={:#x} (CD={} NW={}) pat={:#018x} mtrrcap={:#x} def={:#x} nvar={}",
        m.cr0,
        (m.cr0 >> 30) & 1,
        (m.cr0 >> 29) & 1,
        m.pat,
        m.cap,
        m.def_type,
        m.nvar
    );
    for (i, &(b, k)) in m.var[..m.nvar].iter().enumerate() {
        if k & (1 << 11) != 0 {
            kprintln!(
                "[memtype]   var{} base={:#x} mask={:#x} {}",
                i,
                b,
                k,
                hal::memtype::type_name(b as u8)
            );
        }
    }
    let buf = alloc::vec![1u8; 1 << 20];
    let mut dst = alloc::vec![0u8; 1 << 20];
    let text = report_memtypes as *const () as u64;
    let heap = buf.as_ptr() as u64;
    let frame = hal::mm::alloc_frame().map(|f| {
        let a = f.addr();
        hal::mm::dealloc_frame(f);
        a
    });
    let t0 = hal::rng::rdtsc();
    for _ in 0..8 {
        dst.copy_from_slice(&buf);
        core::hint::black_box(&mut dst);
    }
    let cyc = hal::rng::rdtsc() - t0;
    kprintln!(
        "[memtype] text={:#x}:{} heap={:#x}:{} frame={:#x}:{} heap_copy={} cyc/MiB",
        text,
        hal::memtype::type_name(m.type_of(text)),
        heap,
        hal::memtype::type_name(m.type_of(heap)),
        frame.unwrap_or(0),
        hal::memtype::type_name(m.type_of(frame.unwrap_or(0))),
        cyc / 8
    );
}

static PREEMPTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Acceptance preemption hook: resume the interrupted task through the full
/// `SwitchTask`-equivalent path so any lost register or FP state is visible.
fn preempt_self(cur: &hal::syscall::UserRegs) -> Option<(hal::syscall::UserRegs, u64)> {
    PREEMPTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    Some((*cur, hal::paging::active_pml4()))
}

/// Boot cost calibration (hal::cost_profile): measure every profiled op with
/// the TSC, log it against the CPU's profile, flag drift above 2x, and print
/// the cheapest remote-flush strategy per profile.
fn cost_profile_report() {
    use hal::cost_profile as cp;
    let m = cp::calibrate_robust();
    let prof = cp::detect();
    let name = prof.map_or("unknown", |p| p.name);
    let cal = prof.map_or("-", |p| {
        if p.calibrated {
            "calibrated"
        } else {
            "UNCALIBRATED"
        }
    });
    let mut findings = 0;
    for i in 0..cp::NOP {
        let want = prof.and_then(|p| p.ps[i]);
        let drift = cp::robust_drift_finding(m[i], want);
        // Drift against an UNCALIBRATED profile is advisory, not a finding.
        let drift = drift.filter(|_| prof.is_some_and(|p| p.calibrated));
        findings += usize::from(drift.is_some());
        kprintln!(
            "[cost-profile] {} {} profile_ps={}{}",
            cp::OP_NAMES[i],
            m[i].map_or(String::from("measured_ps=n/a"), |s| alloc::format!(
                "median_ps={} min_ps={} max_ps={} spread={}.{:02}x",
                s.median,
                s.min,
                s.max,
                s.spread_x100() / 100,
                s.spread_x100() % 100
            )),
            want.map_or(String::from("n/a"), |v| alloc::format!("{v}")),
            drift.map_or(String::new(), |r| alloc::format!(
                " FINDING drift={}.{:02}x",
                r / 100,
                r % 100
            )),
        );
    }
    for p in cp::PROFILES {
        kprintln!(
            "[cost-profile] strategy {}: 1 page {:?}, 64 pages {:?}, 4096 pages {:?}",
            p.name,
            cp::cheapest_remote_flush(p, 1),
            cp::cheapest_remote_flush(p, 64),
            cp::cheapest_remote_flush(p, 4096)
        );
    }
    kprintln!(
        "[rust-kernel] cost profile: cpu={name} ({cal}) ops={} findings={findings}",
        cp::NOP
    );
}
