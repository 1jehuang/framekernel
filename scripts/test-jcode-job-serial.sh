#!/usr/bin/env bash
# Test the real job wrapper with a stand-in for the expensive QEMU runner.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT
mkdir -p "$d"/{scripts,target,early,ok}
cp "$here"/{jcode-acceptance,diag-jcode-prebuilt,run-jcode-job}.sh "$d/scripts/"
printf 'stale\n' > "$d/target/qemu-rustc.serial.log"
cat > "$d/scripts/run-qemu-rustc.sh" <<'SH'
#!/usr/bin/env bash
set -eu
if [[ $wrapper == jcode-acceptance ]]; then
  [[ -z ${JCODE_PREBUILT:-} && $JCODE_INPUT_STAGE == staged-source ]]
else
  [[ $JCODE_PREBUILT == "$PWD/jcode-diag.bin" && -z ${JCODE_INPUT_STAGE:-} ]]
fi
[[ $MODE != early ]] || exit 41
printf 'current\n' > "$RUSTC_QEMU_SERIAL_LOG"
SH
chmod +x "$d/scripts/run-qemu-rustc.sh"
cd "$d"; export JCODE_NO_LOCK=1 JCODE_PREBUILT=forbidden JCODE_INPUT_STAGE=staged-source
touch jcode-diag.bin
for wrapper in jcode-acceptance diag-jcode-prebuilt; do
  export wrapper
  mkdir -p "$wrapper"/{early,ok}
  rc=0; MODE=early JOB_OUT="$wrapper/early" bash scripts/"$wrapper".sh || rc=$?
  [[ $rc == 41 && -f "$wrapper"/early/qemu-rustc.serial.log && ! -s "$wrapper"/early/qemu-rustc.serial.log ]]
  MODE=ok JOB_OUT="$wrapper/ok" bash scripts/"$wrapper".sh
  grep -Fxq current "$wrapper"/ok/qemu-rustc.serial.log
  if MODE=early JOB_OUT="$wrapper/ok" bash scripts/"$wrapper".sh 2>/dev/null; then exit 1; else [[ $? == 1 ]]; fi
  grep -Fxq current "$wrapper"/ok/qemu-rustc.serial.log
done
printf 'PASS: early failure, fresh serial capture and overwrite refusal\n'
