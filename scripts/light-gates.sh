#!/usr/bin/env bash
# Fast (seconds) source-only gates run by safe-push.sh before every push, so
# new violations are blocked at push time instead of found later by
# scripts/verify-all.sh. Usage: scripts/light-gates.sh [pushed paths...]
# lint-syscall-panics is a ratchet over the whole tree: with paths given, only
# its findings in the pushed files block, so one owner's red file does not
# block everyone else's unrelated push.
cd "$(dirname "$0")/.." || exit 2
fail=0
run() { # name, cmd...
  local name=$1; shift
  if ! out=$("$@" 2>&1); then echo "$out" | tail -n 20; echo "light-gates: $name FAILED ($*)"; fail=1; fi
}
run serverless-scope python3 scripts/serverless-scope.py selftest
run efi-descriptor-sites python3 scripts/verify-efi-descriptor-sites.py --selftest
run mem-quota-sites python3 scripts/verify-mem-quota-sites.py --selftest
run live-worker-host-tests python3 scripts/test-live-worker-host.py
run live-worker-input-tests python3 scripts/test-live-worker-inputs.py
run live-worker-boot-tests python3 scripts/test-live-worker-boot.py
run modelcheck-runner-tests python3 scripts/test-modelcheck-runner.py
run worker-recovery-tests python3 scripts/test-worker-recovery.py
run xboot-receiver-bytes python3 scripts/test-xboot-receiver-bytes.py
run verify-hal-shells python3 scripts/verify-hal-shells.py
run check-no-double-zero python3 scripts/check-no-double-zero.py
run check-frame-mints bash scripts/check-frame-mints.sh
run verify-secret-flow python3 scripts/verify-secret-flow.py
run verify-pid-reach python3 scripts/verify-pid-reach.py
run verify-pids-flow python3 scripts/verify-pids-flow.py
run verify-frame-release python3 scripts/verify-frame-release-sites.py --mutants
run verify-frame-alloc python3 scripts/verify-frame-alloc-sites.py --mutants
run verify-dma-sites python3 scripts/verify-dma-sites.py --mutants
run verify-ring3-gate python3 scripts/verify-ring3-gate.py
run verify-uaccess-sites python3 scripts/verify-uaccess-sites.py
run verify-ap-trampoline python3 scripts/verify-ap-trampoline.py --mutants
[ -f scripts/verify-clone-resync.py ] && run verify-clone-resync python3 scripts/verify-clone-resync.py --selftest
run verify-snapshot-randomness python3 scripts/verify-snapshot-randomness.py --selftest
run verify-egress-sites python3 scripts/verify-egress-sites.py --selftest
run verify-copy-once python3 scripts/verify-copy-once.py
run check-proof-wiring python3 scripts/check-proof-wiring.py
run check-mutant-scratch python3 scripts/check-mutant-scratch.py --selftest

lint=$(python3 scripts/lint-syscall-panics.py 2>&1); lrc=$?
if [ $lrc -ne 0 ]; then
  if [ $# -eq 0 ]; then
    echo "$lint" | grep '^NEW'; echo "light-gates: lint-syscall-panics red (no pushed paths to attribute; warning only)"
  else
    mine=$(echo "$lint" | grep '^NEW' | while read -r _ f _; do
      for p in "$@"; do [[ $f == "$p" || $f == "$p"/* ]] && { echo "NEW $f"; break; }; done
    done)
    if [ -n "$mine" ]; then
      echo "$lint" | grep -F -f <(echo "$mine" | cut -d' ' -f2); echo "light-gates: lint-syscall-panics FAILED in pushed files (return an errno or justify in scripts/syscall-panic-allowlist.txt)"; fail=1
    else
      echo "light-gates: lint-syscall-panics red elsewhere (not in pushed files), not blocking"
    fi
  fi
fi
exit $fail
