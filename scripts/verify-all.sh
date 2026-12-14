#!/usr/bin/env bash
# Run EVERY proof/boot gate against one commit, so proofs cannot rot silently.
# Each gate runs on the shared cloud runner (scripts/cloud-qemu.sh --rev REV,
# a clean per-job checkout of REV); heavy proof gates go to the --mem64
# runner (Kani ones with RK_IMAGE=rk-kani). Gates run in parallel (the runner
# slots jobs); logs land in target/verify-all/<rev>/attempt.*/<gate>.log and a
# PASS/FAIL table is printed at the end. Exit 0 iff every gate passed.
#
# usage: scripts/verify-all.sh [--rev REV] [--only REGEX] [--list]
#   --rev REV    commit to check (default origin/main, fetched first)
#   --only RE    run only gates whose name matches RE
#   --list       print the gate table and exit
#   RK_VA_LOCAL=1  run each gate locally in a git-archive export instead
#                  (only sensible for the light gates)
set -uo pipefail
export GIT_NO_REPLACE_OBJECTS=1
cd "$(git rev-parse --show-toplevel)" || exit 2
rev=origin/main only='' list=0
while [ $# -gt 0 ]; do
  case $1 in
    --rev) [[ -n ${2:-} ]] || exit 2; rev=$2; shift 2 ;;
    --only) [[ -n ${2:-} ]] || exit 2; only=$2; shift 2 ;;
    --list) list=1; shift ;;
    *) echo "unknown arg $1" >&2; exit 2 ;;
  esac
done

# name | runner (light: local export; std/mem64/kani: cloud runner; local: as is) | command (repo-relative) | owner lane
GATES=(
  "verify-verus|mem64|scripts/verify-verus.sh|all Verus owners"
  "verify-unsafe|kani|scripts/verify-unsafe.sh|asm-unsafe"
  "kani-nopanic-mutants|kani|scripts/kani-nopanic-mutants.sh|nopanic"
  "kani-iommu-mutants|kani|scripts/kani-iommu-mutants.sh|iommu-dma"
  "kani-image-decode-mutants|kani|scripts/kani-image-decode-mutants.sh|nopanic"
  "kani-fwreserved-mutants|kani|scripts/kani-fwreserved-mutants.sh|DMA firmware reservations"
  "kani-ipi-count-mutants|kani|scripts/kani-ipi-count-mutants.sh|TLB shootdown accounting"
  "kani-paging-cost-mutants|kani|scripts/kani-paging-cost-mutants.sh|perf-proofs"
  "kani-sigmail-mutants|kani|scripts/kani-sigmail-mutants.sh|tenancy"
  "kani-safety-harnesses|kani|scripts/kani-safety-harnesses.sh|proof-replay"
  "verify-modelcheck|mem64|scripts/verify-modelcheck.sh|concurrency-models"
  "form-reuse|mem64|scripts/verify-form-reuse.sh|lean-compose isolation"
  "verify-lean-link|mem64|bash scripts/verify-lean-link.sh|lean-compose"
  "verify-frame-scrub-lean|mem64|scripts/verify-frame-scrub-lean.sh|memory ownership"
  "cross-domain-scrub|local|scripts/run-qemu-cross-domain-scrub.sh REV|memory ownership"
  "verify-frame-admission-lean|mem64|scripts/verify-frame-admission-lean.sh|memory ownership"
  "nvme-drop-sites|light|python3 scripts/verify-nvme-drop.py --selftest|iommu-dma"
  "verify-nvme-claim-lean|mem64|scripts/verify-nvme-claim-lean.sh|iommu-dma"
  "verify-stale-tickets-lean|mem64|scripts/verify-stale-tickets-lean.sh|memory ownership"
  "verify-worker-pipes|mem64|scripts/verify-worker-pipes.sh|worker snapshot isolation"
  "verify-cost-lean|mem64|scripts/verify-cost-lean.sh|accounting"
  "verify-pt-cross-lean|mem64|scripts/verify-pt-cross-lean.sh|asm-unsafe"
  "verify-pt-walk-lean|mem64|scripts/verify-pt-walk-lean.sh|asm-unsafe"
  "check-hal-cost-complete|light|python3 scripts/check-hal-cost-complete.py|perf-proofs"
  "check-zero-cost-hal|light|python3 scripts/check-zero-cost-hal.py|perf-proofs"
  "lint-syscall-panics|light|python3 scripts/lint-syscall-panics.py|nopanic"
  "verify-secret-flow|light|python3 scripts/verify-secret-flow.py --mutants|tenancy"
  "secret-type-mutants|std|scripts/secret-type-mutants.sh|tenancy"
  "verify-pid-reach|light|python3 scripts/verify-pid-reach.py|tenancy"
  "verify-pids-flow|light|python3 scripts/verify-pids-flow.py --mutants|tenancy"
  "verify-frame-release|light|python3 scripts/verify-frame-release-sites.py --mutants|memory"
  "verify-frame-alloc|light|python3 scripts/verify-frame-alloc-sites.py --mutants|memory"
  "verify-dma-sites|light|python3 scripts/verify-dma-sites.py --mutants|isolation"
  "verify-ring3-gate|light|python3 scripts/verify-ring3-gate.py|ring3"
  "verify-uaccess-sites|light|python3 scripts/verify-uaccess-sites.py --selftest|usercopy"
  "verify-ap-trampoline|light|python3 scripts/verify-ap-trampoline.py --mutants|asm-unsafe"
  "verify-clone-resync|light|python3 scripts/verify-clone-resync.py --selftest|snapshot"
  "verify-snapshot-randomness|light|python3 scripts/verify-snapshot-randomness.py --selftest|snapshot"
  "verify-egress-sites|light|python3 scripts/verify-egress-sites.py --selftest|isolation"
  "verify-destroy-complete|light|python3 scripts/verify-destroy-complete.py --selftest|tenancy"
  "verify-pin-authority|light|python3 scripts/verify-pin-authority.py --selftest|vfs"
  "verify-hal-shells|light|python3 scripts/verify-hal-shells.py|asm-unsafe"
  "check-no-double-zero|light|python3 scripts/check-no-double-zero.py|frame-alloc"
  "check-frame-mints|light|bash scripts/check-frame-mints.sh|frame-alloc"
  "verify-copy-once|light|python3 scripts/verify-copy-once.py --mutants|usercopy"
  "check-proof-wiring|light|python3 scripts/check-proof-wiring.py --selftest|proof-replay"
  "kani-coresched-mutants|kani|scripts/kani-coresched-mutants.sh|coresched production gate and inductive step"
  "kani-coresched-induct-mutants|local|scripts/kani-coresched-induct-mutants.sh|coresched (justrust hosted Kani)"
  "kani-tenant-reach-mutants|local|scripts/kani-tenant-reach-mutants.sh|tenancy (justrust hosted Kani)"
  "verify-miri|mem64|scripts/verify-miri.sh|ub (C8 OPEN: discovery)"
  "run-qemu|std|scripts/run-qemu.sh|all (also runs check-kernel-softfloat)"
  "entropy-refusal|std|scripts/test-entropy-boot.sh|boot isolation"
  "hostile-mutants|std|scripts/hostile-mutants.sh|tenancy (tenant_hostile H1-H6 mutants)"
  "run-qemu-smt-coresched|std|scripts/run-qemu-smt-coresched.sh|coresched"
  "run-qemu-worker-lifecycle|std|scripts/run-qemu-worker-lifecycle.sh|acceptance-worker"
  "check-worker-lifecycle|light|python3 scripts/check-worker-lifecycle.py --selftest|acceptance-worker"
  "ena-retire-sites|light|python3 scripts/verify-ena-retire.py --selftest|isolation"
  "ena-reset-lean|mem64|scripts/verify-ena-reset.sh|isolation"
  "dma-guard-cas|mem64|scripts/verify-dma-guard-cas.sh|isolation"
  "peer-pressure-tests|light|python3 scripts/test-memcg-pressure.py|tenancy"
  "peer-pressure-lean|mem64|scripts/verify-peer-pressure.sh|tenancy"
  "peer-pressure-qemu|std|scripts/run-qemu-memcg-peer.sh|tenancy"
  "session-chain|mem64|scripts/verify-session-chain.sh|tenancy"
  "root-drain|mem64|scripts/verify-root-drain.sh|tenancy isolation"
  "root-exhaustion|local|scripts/verify-root-exhaustion.sh REV|tenancy isolation"
  "ap-refusals|local|scripts/verify-ap-refusals.sh REV|tenancy isolation"
  "scope-review|light|python3 scripts/test-scope-review.py|acceptance-worker"
  "scope-review-lean|mem64|scripts/verify-scope-review.sh|acceptance-worker"
  "recovery-plan-lean|mem64|scripts/verify-recovery-plan.sh|acceptance-worker"
  "serverless-scope-replay|light|python3 scripts/test-serverless-scope.py|acceptance-worker"
  "live-worker-host-tests|light|python3 scripts/test-live-worker-host.py|acceptance-worker"
  "worker-batch-lean|mem64|scripts/verify-worker-batch-lean.sh|acceptance-worker"
  "drbg-budget|mem64|scripts/verify-drbg-budget.sh|snapshot isolation"
  "worker-recovery-tests|light|python3 scripts/test-worker-recovery.py|acceptance-worker"
  "efi-descriptor-sites|light|python3 scripts/verify-efi-descriptor-sites.py --selftest|boot"
  "mem-quota-sites|light|python3 scripts/verify-mem-quota-sites.py --selftest|boot memory"
  "run-qemu-memcg-launch|std|scripts/run-qemu-memcg-launch.sh|boot memory"
  "release-gate-selftest|light|scripts/release-gate.sh --selftest|release"
  "linked-inventory-tests|light|python3 scripts/test-linked-inventory.py|release"
  "linked-spans-lean|mem64|scripts/verify-linked-spans-lean.sh|release"
  "worker-ranks-lean|mem64|python3 scripts/verify-worker-ranks.py|acceptance-worker"
  "release-attempts|light|python3 scripts/test-release-attempts.py|release"
  "run-qemu-smp4-loop|std|scripts/run-qemu-smp4-loop.sh 5|smp"
  "run-qemu-smp4-entry|std|scripts/run-qemu-smp4-entry.sh|tlb-kpti"
  "run-qemu-smp192|std|scripts/run-qemu-smp192.sh|smp kstack"
  "run-qemu-rustc-smp4|std|scripts/run-qemu-rustc-smp4.sh|perf"
  "run-qemu-net|std|scripts/run-qemu-net.sh|net"
  "run-qemu-net-iommu|std|scripts/run-qemu-net-iommu.sh|iommu-dma"
  "run-qemu-iommu|std|scripts/run-qemu-iommu.sh|iommu-dma"
  "run-qemu-iommu-required|std|scripts/run-qemu-iommu-required.sh|iommu-dma"
  "run-qemu-amd-iommu|std|scripts/run-qemu-amd-iommu.sh|iommu-dma"
  "nvme-reset-timeout|local|scripts/run-qemu-nvme-reset-timeout.sh intel REV|iommu-dma"
  "nvme-command-timeout|local|scripts/run-qemu-nvme-command-timeout.sh intel REV|iommu-dma"
  "amd-nvme-reset-timeout|local|scripts/run-qemu-nvme-reset-timeout.sh amd REV|iommu-dma"
  "amd-nvme-command-timeout|local|scripts/run-qemu-nvme-command-timeout.sh amd REV|iommu-dma"
  "e1000-timeout|local|scripts/verify-e1000-timeout.sh REV|iommu-dma"
  "e1000-missing-fault|local|scripts/verify-e1000-timeout.sh REV fault|iommu-dma"
  "ir-gate|local|scripts/ir-gate.sh REV|irq-isolation"
)

declare -A seen=()
for g in "${GATES[@]}"; do
  name=${g%%|*}
  if ! [[ $name =~ ^[a-zA-Z0-9_-]+$ ]] || [[ -v seen[$name] ]]; then
    echo "verify-all: invalid or duplicate gate: $name" >&2; exit 2
  fi
  seen[$name]=1
done
if [ $list = 1 ]; then
  if command -v column >/dev/null; then printf '%s\n' "${GATES[@]}" | column -t -s'|'
  else printf '%s\n' "${GATES[@]}"; fi
  exit $?
fi
limit=${RK_VA_HEAVY-2}
[[ $limit =~ ^[1-9][0-9]{0,8}$ ]] || { echo 'verify-all: invalid RK_VA_HEAVY' >&2; exit 2; }

if [[ $rev == origin/* ]]; then git fetch -q origin || exit 2; fi
sha=$(git rev-parse --verify --end-of-options "$rev^{commit}") || { echo "bad rev $rev" >&2; exit 2; }
tree=$(git rev-parse "$sha^{tree}") || exit 2
base=target/verify-all/${sha:0:12}
mkdir -p "$base" || exit 2
out=$(mktemp -d "$base/attempt.XXXXXXXX") || exit 2
echo "verify-all: ${sha:0:12} -> $out"

run_gate() { # name runner cmd
  local name=$1 runner=$2 cmd=${3//REV/$sha} log=$out/$1.log t0=$SECONDS rc
  case $runner in
    local) bash -c "$cmd" >"$log" 2>&1 ;;
    *)
      if [ "$runner" = light ] || [ "${RK_VA_LOCAL:-0}" = 1 ]; then
        local d; d=$(mktemp -d "${TMPDIR:-/tmp}/rk-va.XXXXXX") || return 2
        (git archive "$sha" | tar -x -C "$d" &&
          python3 -I scripts/check-revision-tree.py "$tree" "$d" &&
          cd "$d" && bash -c "$cmd") >"$log" 2>&1
        rc=$?; rm -rf "$d"; (exit $rc)
      else
        local pre=()
        case $runner in
          mem64) pre=(--mem64) ;;
          kani) pre=(--mem64); export RK_IMAGE=rk-kani ;;
        esac
        # shellcheck disable=SC2086
        scripts/cloud-qemu.sh "${pre[@]}" --rev "$sha" $cmd >"$log" 2>&1
      fi ;;
  esac
  rc=$?
  echo "$rc $((SECONDS - t0))" >"$out/$name.rc"
}

pids=()
heavy=()
ORDERED=()
for g in "${GATES[@]}"; do [[ $g =~ \|(mem64|kani)\| ]] || ORDERED+=("$g"); done
for g in "${GATES[@]}"; do [[ $g =~ \|(mem64|kani)\| ]] && ORDERED+=("$g"); done
for g in "${ORDERED[@]}"; do
  IFS='|' read -r name runner cmd owner <<<"$g"
  [ -n "$only" ] && ! [[ $name =~ $only ]] && continue
  if [[ $runner == mem64 || $runner == kani ]]; then
    # Heavy gates share one mem64 host: cap concurrency (RK_VA_HEAVY, default 2)
    # so ten Kani/Verus/Lean jobs do not thrash 8 cores for hours.
    while (( ${#heavy[@]} >= limit )); do
      wait -n "${heavy[@]}" 2>/dev/null
      live=(); for p in "${heavy[@]}"; do kill -0 "$p" 2>/dev/null && live+=("$p"); done; heavy=("${live[@]}")
    done
    run_gate "$name" "$runner" "$cmd" &
    heavy+=($!)
  else
    run_gate "$name" "$runner" "$cmd" &
  fi
  pids+=($!)
done
if (( ! ${#pids[@]} )); then echo 'verify-all: no gates selected' >&2; exit 2; fi
wait "${pids[@]}" 2>/dev/null

fail=0
printf '\n%-26s %-5s %6s  %-20s %s\n' GATE RESULT SECS OWNER LOG
for g in "${GATES[@]}"; do
  IFS='|' read -r name runner cmd owner <<<"$g"
  [ -n "$only" ] && ! [[ $name =~ $only ]] && continue
  receipt=$out/$name.rc
  if [[ ! -f $receipt || -L $receipt ]] || ! read -r rc secs <"$receipt" ||
     ! [[ $rc =~ ^[0-9]+$ && $secs =~ ^[0-9]+$ ]] ||
     ! printf '%s %s\n' "$rc" "$secs" | cmp -s - "$receipt"; then
    echo "verify-all: FAIL missing or malformed result for $name" >&2
    fail=1
    continue
  fi
  res=PASS; [ "$rc" = 0 ] || { res=FAIL; fail=1; }
  printf '%-26s %-5s %6s  %-20s %s\n' "$name" "$res" "$secs" "$owner" "$out/$name.log"
done
exit $fail
