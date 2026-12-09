#!/usr/bin/env bash
# Test the real job wrapper with a stand-in for the expensive QEMU runner.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT
mkdir -p "$d"/{scripts,target,early,ok}
cp "$here/jcode-acceptance.sh" "$d/scripts/"
printf 'stale\n' > "$d/target/qemu-rustc.serial.log"
cat > "$d/scripts/run-qemu-rustc.sh" <<'SH'
#!/usr/bin/env bash
set -eu
[[ -z ${JCODE_PREBUILT:-} ]]
[[ $MODE != early ]] || exit 41
printf 'current\n' > "$RUSTC_QEMU_SERIAL_LOG"
SH
chmod +x "$d/scripts/run-qemu-rustc.sh"
cd "$d"; export JCODE_NO_LOCK=1 JCODE_PREBUILT=forbidden
rc=0; MODE=early JOB_OUT=early bash scripts/jcode-acceptance.sh || rc=$?
[[ $rc == 41 && -f early/qemu-rustc.serial.log && ! -s early/qemu-rustc.serial.log ]]
MODE=ok JOB_OUT=ok bash scripts/jcode-acceptance.sh
grep -Fxq current ok/qemu-rustc.serial.log
if MODE=early JOB_OUT=ok bash scripts/jcode-acceptance.sh 2>/dev/null; then exit 1; else [[ $? == 1 ]]; fi
grep -Fxq current ok/qemu-rustc.serial.log
printf 'PASS: early failure, fresh serial capture and overwrite refusal\n'
