#!/usr/bin/env bash
# Concurrency model checking of production kernel code (crates/modelcheck):
# Loom (exhaustive, C11 memory model) and Shuttle (DFS / PCT / random
# schedules) over the real hal/kernel source files, path-included through the
# hal::sync shim (no copies):
#   loom_spinlock    hal/src/spinlock.rs   mutual exclusion, try_lock, unlocked
#   loom_tlb         hal/src/tlb_protocol.rs shootdown ack => no stale TLB
#   loom_frame_alloc hal/src/mm.rs FrameAllocator: FA-1/FA-2 + charge bound
#   loom_ipi_bucket  hal/src/ipi_bucket.rs IPI quota: each period minted once, no overdraw
#   shuttle_tlb      rootset skip soundness, PCID retention (found + fixed the
#                    prune slot-move violation)
#   kernel_futex     kernel/src/linux_abi/futex_shared.rs in tasks::futex_wait
#                    order (found + fixed a lost wakeup; old orders kept as
#                    should_panic so the checker keeps proving the fix matters)
#   shuttle_tlb kpti raw entry/exit-stub CR3 loads (gs:[48]/[56], no
#                    note_cr3): rootset stays sound (no violation)
#   kernel_objledger kernel/src/obj_ledger.rs ObjLedger CAS: no charge past max,
#                    no lost update (load/store mutant caught)
#   kernel_lease     kernel/src/lease_handshake.rs THREAD-SMP reclaim
#                    WANT/SLOT/HELD: no CPU on a root once it is freed, no
#                    lost image, no deadlock with or without dock (7 mutants)
#   kernel_lease_signals DFS of mask decision, post, clear, and handback
#                    under a modeled dock with production record helpers (4 mutants)
#   loom_orderings   weak-memory check of the production NVMe claims, GenCells and lease
#                    handshake orderings (Relaxed model side, so only the
#                    production edges order anything); 9 ordering mutants in
#                    scripts/loom-ordering-mutants.sh (scratch copies)
#   shuttle_cow_timeout CoW break after an unacknowledged shootdown
#                    (tlb::stale_possible re-flush); mutation loses writes
#
# Heavy: run on the cloud runner, or locally via justrust (remote build):
#   scripts/cloud-qemu.sh scripts/verify-modelcheck.sh
#   justrust test -p modelcheck --release
# Env: MODELCHECK_ITERS (Shuttle random/PCT iterations, default 2000; the
# gate uses 20000).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export MODELCHECK_ITERS="${MODELCHECK_ITERS-20000}"
unset RK_TEST_EXPECT_SCHEDULE_COUNT
if command -v justrust >/dev/null 2>&1; then
  # A hosted test process need not inherit the local schedule budget.
  log=$(mktemp "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/modelcheck-build.XXXXXXXX")
  trap 'rm -f "$log"' EXIT
  justrust test -p modelcheck --release --tests --no-run 2>&1 | tee "$log"
  python3 scripts/run-modelcheck-binaries.py "$log"
else
  cargo test -p modelcheck --release -- --test-threads=1
fi
scripts/loom-ordering-mutants.sh
echo "OK: modelcheck clean (MODELCHECK_ITERS=$MODELCHECK_ITERS)"
