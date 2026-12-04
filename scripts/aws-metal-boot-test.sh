#!/usr/bin/env bash
# Automated disposable AWS Nitro .metal UEFI boot verification harness.
# Builds the 64 MiB GPT+FAT32 UEFI image, uploads non-zero 512 KiB blocks
# directly via AWS EBS Direct API (no S3 bucket or vmimport IAM role needed),
# registers a UEFI AMI, boots a disposable .metal instance, checks EC2 serial
# console output for `[rust-kernel]`, and ALWAYS terminates the instance and
# cleans up the temporary AMI/snapshot on exit.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REGION="${AWS_REGION:-us-east-1}"
INSTANCE_TYPE="${AWS_METAL_TYPE:-c7i.large}"
MAX_WAIT_SECS="${MAX_WAIT_SECS:-240}"
INSTANCE_ID=""
AMI_ID=""
SNAP_ID=""
DATA_SNAP_ID=""

cleanup() {
  if [[ -n "$INSTANCE_ID" ]]; then
    echo "[aws-metal] terminating disposable instance $INSTANCE_ID..."
    for t in 1 2 3 4 5; do
      aws ec2 terminate-instances --region "$REGION" --instance-ids "$INSTANCE_ID" >/dev/null 2>&1 && break
      sleep $(( t * 5 ))
    done
  fi
  if [[ -n "$AMI_ID" ]]; then
    echo "[aws-metal] deregistering temporary AMI $AMI_ID..."
    aws ec2 deregister-image --region "$REGION" --image-id "$AMI_ID" >/dev/null 2>&1 || true
  fi
  if [[ -n "$DATA_SNAP_ID" ]]; then
    echo "[aws-metal] deleting workload data snapshot $DATA_SNAP_ID..."
    aws ec2 delete-snapshot --region "$REGION" --snapshot-id "$DATA_SNAP_ID" >/dev/null 2>&1 || true
  fi
  if [[ -n "$SNAP_ID" ]]; then
    echo "[aws-metal] deleting temporary snapshot $SNAP_ID..."
    aws ec2 delete-snapshot --region "$REGION" --snapshot-id "$SNAP_ID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# BOOT_MODE=uefi (default) or bios (GRUB MBR + Multiboot2 via crates/boot-bios).
BOOT_MODE="${BOOT_MODE:-uefi}"
# Benchmarks must measure an optimized kernel: default to the release profile
# (RELEASE=0 opts back into the unoptimized dev build for debugging).
export RELEASE="${RELEASE:-1}"
# Fail closed on metal: a kernel built for AWS refuses bus mastering if no
# DMAR/IVRS is found. Only the labeled IOMMU-off perf A/B arm (BIOS_FEATURES
# containing iommu-off) opts out; anything else must set RK_REQUIRE_IOMMU=0
# explicitly.
if [[ "${BIOS_FEATURES:-}" == *iommu-off* ]]; then
  export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}"
  echo "[aws-metal] IOMMU-OFF perf arm (not isolation acceptance)"
else
  export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-1}"
fi
echo "[aws-metal] RK_REQUIRE_IOMMU=$RK_REQUIRE_IOMMU"
# The 0xa1f00000 PCI 16550 BAR was measured on c7i.metal; other types rely on
# ACPI SPCR / PCI discovery in hal::serial (an early override at a wrong address
# could poke another device's BAR).
case "${AWS_METAL_TYPE:-}" in c7i.metal*) DEFAULT_UART=rk.uart=mmio,0xa1f00000 ;; *) DEFAULT_UART= ;; esac
if [[ -n "${PREBUILT_IMG:-}" ]]; then
  # Image built elsewhere (e.g. the cloud runner: no builds on the operator laptop).
  IMG="$PREBUILT_IMG"; [[ -f "$IMG" ]] || { echo "[aws-metal] missing PREBUILT_IMG $IMG" >&2; exit 1; }
  case "$BOOT_MODE" in hybrid) AMI_BOOT_MODE=uefi-preferred ;; bios) AMI_BOOT_MODE=legacy-bios ;; *) AMI_BOOT_MODE=uefi ;; esac
  echo "[aws-metal] using prebuilt $BOOT_MODE image $IMG"
elif [[ "$BOOT_MODE" == "hybrid" ]]; then
  # M6: one GPT image with pMBR GRUB + ESP; AMI boot mode uefi-preferred lets EC2
  # pick UEFI where the instance type supports it and legacy BIOS otherwise.
  BIOS_LAYOUT=hybrid BIOS_KERNEL_CMDLINE="${BIOS_KERNEL_CMDLINE-$DEFAULT_UART}" "$ROOT/scripts/build-bios-img.sh"
  IMG="$ROOT/target/rust-kernel-bios.img"
  AMI_BOOT_MODE=uefi-preferred
elif [[ "$BOOT_MODE" == "bios" ]]; then
  BIOS_KERNEL_CMDLINE="${BIOS_KERNEL_CMDLINE-$DEFAULT_UART}" "$ROOT/scripts/build-bios-img.sh"
  IMG="$ROOT/target/rust-kernel-bios.img"
  AMI_BOOT_MODE=legacy-bios
else
  "$ROOT/scripts/build-uefi-img.sh"
  IMG="$ROOT/target/rust-kernel-uefi.img"
  AMI_BOOT_MODE=uefi
fi

if [[ "${1:-}" == "--dry-run" || "${DRY_RUN:-0}" == 1 ]]; then
  [[ -z "${ROOTFS_TAR:-}" || -f "$ROOTFS_TAR" ]] || { echo "[aws-metal] dry-run: missing ROOTFS_TAR $ROOTFS_TAR" >&2; exit 1; }
  echo "[aws-metal] dry-run ok: $BOOT_MODE image ready at $IMG (rootfs ${ROOTFS_TAR:-none}; target: $INSTANCE_TYPE in $REGION, max TTL ${MAX_WAIT_SECS}s)"
  exit 0
fi

echo "[aws-metal] starting 1 GiB EBS Direct snapshot in $REGION..."
SNAP_ID=$(aws ebs start-snapshot --region "$REGION" --volume-size "${ROOT_GIB:-1}" \
  --description "framekernel-$BOOT_MODE-boot-test" \
  --tags Key=rk:test,Value=framekernel \
  --query 'SnapshotId' --output text)
echo "[aws-metal] snapshot started: $SNAP_ID"

# Upload non-zero 512 KiB blocks via EBS Direct API
CHANGED_BLOCKS=$(python3 - "$IMG" "$SNAP_ID" "$REGION" <<'PY'
import base64, hashlib, subprocess, sys, tempfile, time

img_path, snap_id, region = sys.argv[1], sys.argv[2], sys.argv[3]
BLOCK = 512 * 1024
zeros = bytes(BLOCK)
count = 0

with open(img_path, "rb") as f:
    idx = 0
    while True:
        chunk = f.read(BLOCK)
        if not chunk:
            break
        if len(chunk) < BLOCK:
            chunk = chunk + bytes(BLOCK - len(chunk))
        if chunk != zeros:
            csum = base64.b64encode(hashlib.sha256(chunk).digest()).decode("ascii")
            with tempfile.NamedTemporaryFile() as tf:
                tf.write(chunk)
                tf.flush()
                for attempt in range(5):
                  r = subprocess.run([
                    "aws", "ebs", "put-snapshot-block",
                    "--region", region,
                    "--snapshot-id", snap_id,
                    "--block-index", str(idx),
                    "--block-data", tf.name,
                    "--data-length", str(BLOCK),
                    "--checksum", csum,
                    "--checksum-algorithm", "SHA256",
                  ], stdout=subprocess.DEVNULL)
                  if r.returncode == 0:
                    break
                  time.sleep(2 ** attempt)
                else:
                  sys.exit(f"put-snapshot-block {idx} failed after retries")
            count += 1
        idx += 1

print(count)
PY
)
echo "[aws-metal] uploaded $CHANGED_BLOCKS non-zero 512 KiB blocks; completing snapshot..."
aws ebs complete-snapshot --region "$REGION" --snapshot-id "$SNAP_ID" \
  --changed-blocks-count "$CHANGED_BLOCKS" >/dev/null

echo "[aws-metal] waiting for snapshot $SNAP_ID to become available..."
aws ec2 wait snapshot-completed --region "$REGION" --snapshot-ids "$SNAP_ID"

# Optional second NVMe volume carrying a USTAR rootfs at LBA 100 (the kernel
# probes every NVMe namespace there), e.g. ROOTFS_TAR=target/rustc-rootfs.tar
# Jcode (~2.3 GiB tar): ROOTFS_TAR=<run-qemu-rustc.sh JCODE_INPUT_STAGE output>
#   BIOS_FEATURES=workload-bench,jcode-workload MAX_WAIT_SECS sized to the build.
# for the rustc/Cargo workload acceptance suite.
EXTRA_BDM=""
if [[ -n "${ROOTFS_TAR:-}" ]]; then
  DATA_GIB="${DATA_GIB:-$(( ($(stat -c %s "$ROOTFS_TAR") + 51200) / 1073741824 + 1 ))}"
  # gp3 Iops=16000 requires >= 32 GiB (500 IOPS/GiB); identical to aws-linux-baseline.sh.
  (( DATA_GIB >= 32 )) || DATA_GIB=32
  DATA_IMG="$ROOT/target/aws-rootfs-data-$$.img"
  rm -f "$DATA_IMG"; truncate -s "${DATA_GIB}G" "$DATA_IMG"
  dd if="$ROOTFS_TAR" of="$DATA_IMG" bs=4M oflag=seek_bytes seek=51200 conv=notrunc status=none
  DATA_SNAP_ID=$(aws ebs start-snapshot --region "$REGION" --volume-size "$DATA_GIB" \
    --description "framekernel-rootfs-data" --tags Key=rk:test,Value=framekernel \
    --query 'SnapshotId' --output text)
  echo "[aws-metal] uploading ${DATA_GIB} GiB rootfs data volume to $DATA_SNAP_ID..."
  N=$("$ROOT/scripts/ebs-direct-upload.py" "$DATA_IMG" "$DATA_SNAP_ID" "$REGION"); rm -f "$DATA_IMG"
  aws ebs complete-snapshot --region "$REGION" --snapshot-id "$DATA_SNAP_ID" --changed-blocks-count "$N" >/dev/null
  aws ec2 wait snapshot-completed --region "$REGION" --snapshot-ids "$DATA_SNAP_ID"
  echo "[aws-metal] rootfs data snapshot ready ($N blocks)"
  EXTRA_BDM="DeviceName=/dev/sdb,Ebs={SnapshotId=$DATA_SNAP_ID,VolumeType=gp3,VolumeSize=$DATA_GIB,Iops=16000,Throughput=1000,DeleteOnTermination=true}"
fi

AMI_ID=$(aws ec2 register-image --region "$REGION" \
  --name "framekernel-$BOOT_MODE-$(date +%s)-$$-$RANDOM" \
  --architecture x86_64 --boot-mode "$AMI_BOOT_MODE" --ena-support \
  --virtualization-type hvm \
  --root-device-name /dev/xvda \
  --block-device-mappings "DeviceName=/dev/xvda,Ebs={SnapshotId=$SNAP_ID,VolumeType=gp3,VolumeSize=${ROOT_GIB:-1},DeleteOnTermination=true}" ${EXTRA_BDM:+"$EXTRA_BDM"} \
  --tag-specifications "ResourceType=image,Tags=[{Key=rk:test,Value=framekernel}]" \
  --query 'ImageId' --output text)
echo "[aws-metal] registered UEFI AMI: $AMI_ID"

echo "[aws-metal] launching disposable $INSTANCE_TYPE ($AMI_ID) with bounded TTL (${MAX_WAIT_SECS}s)..."
# SPOT=1: one-time Spot (terminate on interruption), SPOT_MAX_PRICE caps USD/h; TTL guard/reap unchanged.
SPOT_ARGS=(); [[ "${SPOT:-0}" == 1 ]] && SPOT_ARGS=(--instance-market-options "MarketType=spot,SpotOptions={SpotInstanceType=one-time,InstanceInterruptionBehavior=terminate${SPOT_MAX_PRICE:+,MaxPrice=$SPOT_MAX_PRICE}}")
INSTANCE_ID=$(aws ec2 run-instances --region "$REGION" \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --instance-initiated-shutdown-behavior terminate ${SPOT_ARGS[@]+"${SPOT_ARGS[@]}"} \
  --metadata-options HttpTokens=optional,HttpEndpoint=enabled \
  --tag-specifications "ResourceType=instance,Tags=[{Key=rk:test,Value=framekernel},{Key=rk:expires,Value=$(( $(date +%s) + MAX_WAIT_SECS + 600 ))},{Key=Name,Value=fk-test-$BOOT_MODE}]" \
  --query 'Instances[0].InstanceId' --output text)
echo "[aws-metal] instance launched: $INSTANCE_ID"
# Hard TTL guard independent of this shell (survives SIGKILL of the harness).
DEADLINE=$(( $(date +%s) + MAX_WAIT_SECS + ${GUARD_GRACE_SECS:-180} ))
setsid nohup "$ROOT/scripts/aws-ttl-guard.sh" "$REGION" "$INSTANCE_ID" "$DEADLINE" "$AMI_ID" "$SNAP_ID" >/dev/null 2>&1 < /dev/null &
echo "[aws-metal] TTL guard armed (log /tmp/rk-aws-guard-$INSTANCE_ID.log)"

# Stream the real serial: merge the --latest window with the full buffer
# (--latest alone stayed empty for minutes on c8a.metal), echo each new line
# live as "[serial] ...", and optionally fail fast on NVMe IRQ (see
# aws-serial-watch.sh). The accumulated, de-duplicated log is .all.log.
. "$ROOT/scripts/aws-serial-watch.sh"
ALL="/tmp/rk-console-$INSTANCE_ID.all.log"
LAUNCH_TS=$(date +%s)
for i in $(seq 1 $((MAX_WAIT_SECS / 10))); do
  LATEST=$(aws ec2 get-console-output --region "$REGION" --instance-id "$INSTANCE_ID" --latest --query 'Output' --output text 2>/dev/null || true)
  FULL=$(aws ec2 get-console-output --region "$REGION" --instance-id "$INSTANCE_ID" --query 'Output' --output text 2>/dev/null || true)
  [[ $LATEST == None ]] && LATEST=""; [[ $FULL == None ]] && FULL=""
  sw_ingest "$ALL" "$FULL"$'\n'"$LATEST"
  OUT=$LATEST; [[ -n $OUT ]] || OUT=$FULL
  if [[ "${NVME_FAILFAST:-0}" == 1 && -z $SW_FIRST_TS ]] && (( $(date +%s) - LAUNCH_TS >= ${NVME_FAILFAST_BOOT_SECS:-1200} )); then
    echo "[aws-metal] FAIL-FAST: no serial output within ${NVME_FAILFAST_BOOT_SECS:-1200}s of launch; terminating now (EXIT trap)" >&2
    exit 3
  fi
  if [[ "${NVME_FAILFAST:-0}" == 1 && -n $SW_FIRST_TS ]]; then
    if ! sw_nvme_check "$ALL" $(( $(date +%s) - SW_FIRST_TS )); then
      echo "[aws-metal] FAIL-FAST: $SW_REASON; terminating now (EXIT trap)" >&2
      exit 3
    fi
  fi
  # Per-workload hard timeout for the rk guest: if the serial console has not
  # changed for RK_STALL_SECS (default 1800, the baselines' per-workload limit),
  # one workload is hung. Record TIMEOUT with the last line and stop (the EXIT
  # trap terminates the instance) instead of burning the rest of the TTL.
  sum=$SW_SEEN
  if (( SW_SEEN > 0 )) && [[ "$sum" == "${last_sum:-}" ]]; then
    if (( $(date +%s) - stall_since >= ${RK_STALL_SECS:-1800} )); then
      echo "[aws-metal] TIMEOUT: no console progress for ${RK_STALL_SECS:-1800}s; last line: $(tail -n 1 "$ALL")" >&2
      exit 1
    fi
  else
    last_sum=$sum; stall_since=$(date +%s)
  fi
  printf '%s\n' "$OUT" > "/tmp/rk-console-$INSTANCE_ID.log"
  # Wait for the full self-test (and [bench] line), not just the first marker.
  if grep -aqE "${SUCCESS_PATTERN:-self-tests passed}" "$ALL" 2>/dev/null; then
    OUT=$(cat "$ALL")
    if [[ "$INSTANCE_TYPE" == *metal* ]]; then KIND="bare-metal"; else KIND="NON-METAL (virtualized Nitro, interim evidence only)"; fi
    echo "[aws-metal] SUCCESS: $KIND serial boot verified on $INSTANCE_TYPE!"
    echo "----------------------------------------------------------------"
    echo "$OUT" | grep -E "\[rust-kernel\]|\[ring3\]|\[usertest\]|\[std-musl\]|\[bench\]|ENA" | tail -n 35
    echo "----------------------------------------------------------------"
    # ENA lines print early and can scroll out of the 64 KiB window on long
    # workload-bench runs, so check the accumulated log.
    grep -a "ENA" "$ALL" | awk '!s[$0]++' || true
    if grep -aq "ENA NET ok: external HTTP GET /latest/meta-data/instance-id status=\"HTTP/1.0 200 OK\".*body=\"$INSTANCE_ID\"" "$ALL"; then
      echo "[aws-metal] ENA external TCP/HTTP verified: kernel fetched its own instance-id $INSTANCE_ID from IMDS"
    else
      echo "[aws-metal] ENA external HTTP exchange line not in console window (scrolled); the [verdict] check below decides"
    fi
    if grep -aq 'ENA NET ok: internet HTTP GET http://checkip.amazonaws.com/ .*matches_imds_public_ip=true' "$ALL"; then
      echo "[aws-metal] ENA internet TCP/HTTP verified: DNS + GET checkip.amazonaws.com via VPC gateway echoed the instance public IP"
    else
      echo "[aws-metal] ENA internet-routed HTTP exchange line not in console window (scrolled); the [verdict] check below decides"
    fi
    # End-of-run verdict line (stats::print_verdicts) survives console scroll.
    # Default: require ENA IMDS+internet HTTP and IOMMU attachment with a
    # non-full DMA ledger. Opt out only with labelled REQUIRE_ENA_HTTP=0 /
    # RK_REQUIRE_IOMMU=0 runs.
    VERDICT=$(grep -a '^\[verdict\]' "$ALL" | tail -n 1 || true)
    echo "[aws-metal] $VERDICT"
    if [[ -z "$VERDICT" ]]; then
      echo "[aws-metal] FAILED: no [verdict] line in console" >&2; exit 1
    fi
    if [[ "${REQUIRE_ENA_HTTP:-1}" == 1 ]]; then
      for want in "ena=ok" "imds_http=true" "internet_http=true" "imds_instance_id=\"$INSTANCE_ID\""; do
        [[ "$VERDICT" == *"$want"* ]] || { echo "[aws-metal] FAILED: verdict missing $want" >&2; exit 1; }
      done
    else
      echo "[aws-metal] NOTE: ENA HTTP requirement disabled (REQUIRE_ENA_HTTP=0)"
    fi
    if [[ "${RK_REQUIRE_IOMMU:-1}" == 1 ]]; then
      [[ "$VERDICT" =~ attached=([0-9]+)\ dma_ledger=([0-9]+)/([0-9]+) ]] || { echo "[aws-metal] FAILED: verdict lacks IOMMU fields" >&2; exit 1; }
      if (( BASH_REMATCH[1] == 0 )); then echo "[aws-metal] FAILED: IOMMU attached=0" >&2; exit 1; fi
      if (( BASH_REMATCH[2] >= BASH_REMATCH[3] )); then echo "[aws-metal] FAILED: DMA ledger full at end of run" >&2; exit 1; fi
      [[ "$VERDICT" == *"nvme_disabled=0"* ]] || { echo "[aws-metal] FAILED: NVMe disabled (fail-closed)" >&2; exit 1; }
    else
      echo "[aws-metal] NOTE: IOMMU requirement disabled (RK_REQUIRE_IOMMU=0)"
    fi
    if [[ -n "${REQUIRE_MARKERS:-}" ]]; then
      IFS='|' read -ra MARKS <<< "$REQUIRE_MARKERS"
      for m in "${MARKS[@]}"; do
        if ! grep -Fq "$m" "/tmp/rk-console-$INSTANCE_ID.all.log"; then
          echo "[aws-metal] FAILED: missing required marker: $m" >&2; exit 1
        fi
        echo "[aws-metal] marker ok: $m"
      done
    fi
    exit 0
  fi
  echo "[aws-metal] t=$((i * 10))s/${MAX_WAIT_SECS}s serial_lines=$SW_SEEN"
  sleep 10
done

echo "[aws-metal] FAILED: timed out waiting for [rust-kernel] serial output" >&2
if [[ -n "${OUT:-}" && "$OUT" != "None" ]]; then
  echo "--- last console output ---" >&2
  echo "$OUT" | tail -n 30 >&2
fi
exit 1
