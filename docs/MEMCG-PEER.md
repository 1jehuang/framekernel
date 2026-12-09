# Independent memory domains under OOM pressure

Run `scripts/run-qemu-memcg-peer.sh` locally (KVM, OVMF, two single-threaded cores). The opt-in fixture prints the directory containing the serial log. No cloud account is used.

**Before OOM:** CPU 0 runs a Ring 3 child faulting in anonymous pages under its 64 MiB firmware ceiling. CPU 1 explicitly selects a different charge domain and services one kernel-side frame request at each of three rising victim watermarks: 16, 32 and 48 MiB. Each request allocates, writes and releases one frame. Peer usage must go from one reserved frame to two and back to one at the unchanged 4096-frame ceiling. Each request must finish within one guest TSC second, excluding the wait for its watermark and serial printing. Each completion checks that victim usage has not fallen and its kill counter has not advanced. The host checks these records precede the actual OOM and reap records.

**After OOM:** The victim parent must reap its child with SIGKILL and reuse 32 MiB. The parent is not the independent peer. A separate Ring 3 tenant then dirties and reads back 1,024 anonymous pages in the peer domain and releases them. Its run must not change the victim domain's accounting. Only the victim kill count may advance, by exactly one.

One local QEMU run observed 4,786, 2,274 and 2,170 guest TSC cycles per frame request at 4,096, 8,192 and 12,288 victim frames respectively, before the kill. These are three samples, not a latency distribution or a production bound. This demonstrates concurrent **kernel-side frame service** in the peer charge domain, not simultaneous Ring 3 tenant scheduling, automatic scheduler domain propagation or bare-metal behavior.

## Prerequisite for a pre-OOM Ring 3 peer

`linux_abi/tasks.rs::ensure_session` adopts one BSP-pinned root and records one caller-owned base PML4 in the shared `SCHED`. Root exit sets `draining`, retires other CPUs' tasks, and tears down parked survivors. A second `run_build_fixture` on an AP is therefore not an independent session. Nor does forking a second process assign a second charge domain: `hal::mm::set_current_domain` selects a CPU slot, and the ordinary scheduler does not restore it from `TaskMeta` on dispatch.

A safe launcher needs independently owned root lifetimes (including PML4 cleanup and exit), a trusted tenant/domain binding inherited by each root's descendants, and dispatch that installs that binding before faults or usercopies on every CPU. It must preserve the hardware Ring 3 tenant gate, not merely change the allocator slot. Pinning two processes to different CPUs does not provide these guarantees.

Acceptance for that launcher: issue a fresh challenge only after victim usage crosses a watermark; have the peer compute and return its reply from userspace. Attribute the reply at the kernel boundary to its expected root and domain. Repeat at a strictly higher victim watermark with the original kill counter unchanged, then observe the victim OOM and reap. Neither an AP kernel callback nor a reply first observed after the kill counts. The current harness does not pass this stronger criterion.
