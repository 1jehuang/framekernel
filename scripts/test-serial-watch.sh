#!/usr/bin/env bash
# Offline test for scripts/aws-serial-watch.sh (live serial merge + NVMe fail-fast).
set -euo pipefail
cd "$(dirname "$0")"; . ./aws-serial-watch.sh
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT; all=$t/all.log; fails=0
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fails=$((fails+1)); }
# --latest empty, full buffer has lines: they stream live once each.
o=$(sw_ingest "$all" $'[rust-kernel] a\r\n[rust-kernel] b'$'\n'"")
[[ $o == $'[serial] [rust-kernel] a\n[serial] [rust-kernel] b' ]] && ok "full buffer streams" || bad "full buffer streams: $o"
SW_SEEN=$(wc -l < "$all")  # $(...) ran sw_ingest in a subshell; the harness calls it directly
o=$(sw_ingest "$all" $'[rust-kernel] b\n[rust-kernel] c')
[[ $o == '[serial] [rust-kernel] c' ]] && ok "overlap deduped, new line streamed" || bad "dedupe: $o"
# Fail-fast rules.
rc=0; sw_nvme_check "$all" 599 || rc=$?; (( rc == 0 )) && ok "no marker, inside window: continue" || bad "early abort"
rc=0; sw_nvme_check "$all" 600 || rc=$?; (( rc == 3 )) && ok "no marker past window: abort" || bad "missing-marker abort"
echo '[rust-kernel] NVMe A/B read 256 KiB x11: poll median=1393us min=1334us, irq median=42941533us min=1us' >> "$all"
rc=0; sw_nvme_check "$all" 10 || rc=$?; (( rc == 3 )) && ok "irq median 42.9 s: abort" || bad "slow irq abort"
sed -i 's/irq median=42941533us/irq median=9000us/' "$all"
rc=0; sw_nvme_check "$all" 9999 || rc=$?; (( rc == 0 )) && ok "irq median 9 ms: continue" || bad "fast irq continue"
: > "$all"; echo '[rust-kernel] NVMe irq_live=true polls=0 irq_cmds=12 irq_wakes=12 device_irqs=12' >> "$all"
rc=0; sw_nvme_check "$all" 9999 || rc=$?; (( rc == 0 )) && ok "irq_live marker: continue" || bad "marker continue"
echo '[rust-kernel] NVMe irq_live=false FAILED' >> "$all"
rc=0; sw_nvme_check "$all" 1 || rc=$?; (( rc == 3 )) && ok "irq_live FAILED: abort" || bad "FAILED abort"
(( fails == 0 )) && echo "test-serial-watch: PASS" || { echo "test-serial-watch: $fails FAIL"; exit 1; }
