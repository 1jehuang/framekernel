#!/usr/bin/env bash
# Shared cloud QEMU/KVM runner: one persistent c8i (EC2 nested virtualization)
# instance that runs heavy QEMU jobs (run-qemu.sh, run-qemu-rustc.sh, qbench,
# Jcode build) instead of the laptop. Metal stays the source of truth for
# benchmark numbers; this runner is for correctness runs and A/B comparisons.
#
# usage:
#   scripts/cloud-qemu.sh [--dirty] [--rev REV] <script> [args...]
#       Push the tree to the runner, run <script> (repo-relative, e.g.
#       scripts/run-qemu.sh) in a fresh per-job checkout, stream the log, and
#       exit with the job's exit code. Default tree is HEAD (committed);
#       --rev runs another commit; --dirty overlays the working tree
#       (tracked + untracked, not ignored) on top of HEAD.
#       Files the job writes to $JOB_OUT (exported) are copied back to
#       target/cloud-qemu/<job>/.
#   scripts/cloud-qemu.sh up|status|ssh|stop|terminate
#       RK_NO_LAUNCH=1: fail (rc 3) instead of launching when no runner exists.
#   scripts/cloud-qemu.sh --mem64 ...   same, on a separate r8i.2xlarge (64 GiB)
#       runner; RK_IMAGE=rk-kani selects an image with cargo-kani installed,
#       e.g. RK_IMAGE=rk-kani KANI_JOBS=1 scripts/cloud-qemu.sh --mem64 scripts/verify-unsafe.sh
#
# Lifetime: tagged rk:test=rust-kernel + rk:role=cloud-qemu, rk:expires = launch
# + 10 h (aws-reap.sh terminates after that; a detached aws-ttl-guard.sh does
# the same from this machine). On the runner, a systemd timer powers the
# instance off (instance-initiated shutdown = stop) after 30 min without a
# running job; the next cloud-qemu.sh call starts it again (caches kept).
set -euo pipefail
# The whole body is one compound command so bash parses it before running:
# editing this file (git pull) never shifts the offset of an in-flight job.
{
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REGION="${AWS_REGION:-us-east-1}"
# --mem64 (first arg) selects a second runner for memory-heavy jobs (Kani).
ROLE=cloud-qemu; DEF_TYPE=c8i.4xlarge
RUST_VER="${CLOUD_QEMU_RUST:-$(rustup run stable rustc -V | awk '{print $2}')}"
if [[ "${1:-}" == --mem64 ]]; then ROLE=cloud-qemu-mem; DEF_TYPE=r8i.2xlarge; shift; fi
TYPE="${CLOUD_QEMU_TYPE:-$DEF_TYPE}"
TTL_SECS="${CLOUD_QEMU_TTL_SECS:-36000}"
IDLE_MIN="${CLOUD_QEMU_IDLE_MIN:-30}"
DISK_GIB="${CLOUD_QEMU_DISK_GIB:-200}"
SG_NAME=rk-cloud-qemu
KEY="${CLOUD_QEMU_KEY:-$HOME/.ssh/id_ed25519}"
SSH_OPTS=(-i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
          -o ServerAliveInterval=30 -o ServerAliveCountMax=6 -o ConnectTimeout=10)
log() { echo "[cloud-qemu] $*" >&2; }
retry() { local i; for i in 1 2 3 4 5; do "$@" && return 0; log "retry $i: $1 failed"; sleep $((i*10)); done; return 1; }

# Prints "iid state ip" of the role's runner, or nothing if there is none.
# An AWS/API/DNS error is an error (non-zero), never "no runner": treating it
# as "none" made up() try to launch during a DNS outage.
find_instance() {
  local out
  out=$(aws ec2 describe-instances --region "$REGION" \
    --filters Name=tag:rk:role,Values=$ROLE Name=tag:rk:test,Values=rust-kernel,framekernel \
              Name=instance-state-name,Values=pending,running,stopping,stopped \
    --query 'Reservations[].Instances[].[InstanceId,State.Name,PublicIpAddress]' --output text) \
    || { log "describe-instances failed (AWS API/network error); not treating as no runner"; return 2; }
  printf '%s\n' "$out" | head -1
}

ensure_sg() {
  local vpc sg ip
  vpc=$(aws ec2 describe-vpcs --region "$REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)
  sg=$(aws ec2 describe-security-groups --region "$REGION" --filters Name=group-name,Values=$SG_NAME Name=vpc-id,Values="$vpc" \
       --query 'SecurityGroups[0].GroupId' --output text)
  if [[ "$sg" == None || -z "$sg" ]]; then
    sg=$(aws ec2 create-security-group --region "$REGION" --group-name $SG_NAME --vpc-id "$vpc" \
         --description "rust-kernel cloud QEMU runner (ssh from operator IP only)" \
         --tag-specifications 'ResourceType=security-group,Tags=[{Key=rk:test,Value=framekernel}]' --query GroupId --output text)
  fi
  ip=$(curl -fsS https://checkip.amazonaws.com)
  aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$sg" \
    --ip-permissions "IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=$ip/32,Description=cloud-qemu-operator}]" >/dev/null 2>&1 || true
  echo "$sg"
}

userdata() {
  cat <<EOF
#!/bin/bash
set -x
U=ubuntu; H=/home/\$U
echo '$(cat "$KEY.pub")' >> \$H/.ssh/authorized_keys
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -yq qemu-system-x86 ovmf build-essential musl-tools python3 rsync git curl \
  dosfstools mtools gdisk e2fsprogs xxd jq >/var/log/rk-apt.log 2>&1
usermod -aG kvm \$U; chmod 666 /dev/kvm || true
install -d -o \$U -g \$U /srv/rk /srv/rk/jobs
sudo -u \$U git init -q --bare /srv/rk/repo.git
# Jobs run in an Arch Linux container so host paths, glibc, clang/lld, grub
# and OVMF match the dev laptops the repo scripts are written for.
apt-get install -yq docker.io >>/var/log/rk-apt.log 2>&1
usermod -aG docker \$U
install -d -o \$U -g \$U /srv/rk/cargo-registry
cat > /srv/rk/Dockerfile <<'EOS'
FROM archlinux:latest
RUN pacman -Syu --noconfirm --needed base-devel git rsync python qemu-base edk2-ovmf clang lld llvm grub mtools dosfstools gptfdisk util-linux e2fsprogs zstd xz jq vim curl musl ripgrep rustup sudo bubblewrap && pacman -Scc --noconfirm
RUN useradd -m -u 1000 -G kvm rk 2>/dev/null || (groupadd -f kvm && useradd -m -u 1000 -G kvm rk); echo 'rk ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/rk
USER rk
# Pin "stable" to the operator's stable rustc (the guest rootfs packs the host
# rustc/cargo, so a newer cargo would change the workload under test).
RUN rustup toolchain install $RUST_VER --profile minimal -c rust-src,rustfmt,clippy -t x86_64-unknown-linux-musl,x86_64-unknown-none,x86_64-unknown-uefi \\
  && cd ~/.rustup/toolchains && rm -rf stable-x86_64-unknown-linux-gnu && ln -s $RUST_VER-x86_64-unknown-linux-gnu stable-x86_64-unknown-linux-gnu \\
  && rustup default stable && rustup run stable rustc -V
EOS
docker build -q -t rk-arch -f /srv/rk/Dockerfile /srv/rk >/var/log/rk-docker.log 2>&1
cat > /srv/rk/Dockerfile.kani <<'EOS'
FROM rk-arch
RUN cargo install --locked kani-verifier && cargo kani setup
# herd7 for scripts/run-litmus.sh (verify-unsafe.sh step 5)
RUN sudo pacman -S --noconfirm --needed opam ocaml && opam init -y -q --disable-sandboxing --bare \\
  && opam switch create -y herd ocaml-system && opam install -y --switch=herd herdtools7 && opam clean -a
EOS
cat > /usr/local/bin/rk-idle-check <<'EOS'
#!/bin/bash
# Power off (instance shutdown behavior = stop) after $IDLE_MIN min without a job.
pgrep -f '^bash /usr/local/bin/rk-job' >/dev/null && { touch /srv/rk/last-activity; exit 0; }
last=\$(stat -c %Y /srv/rk/last-activity 2>/dev/null || echo 0)
up=\$(cut -d. -f1 /proc/uptime)
(( up > $IDLE_MIN*60 && \$(date +%s) - last > $IDLE_MIN*60 )) && { logger rk-idle-check: idle, powering off; shutdown -h now; }
# Job src/ pruning (out/ kept) runs from cloud-qemu.sh via scripts/rk-prune.sh.
exit 0
EOS
cat > /usr/local/bin/rk-job.new <<'EOS'
#!/bin/bash
# rk-job JOB REV DIRTY(0|1) SCRIPT [ARGS...]: fresh checkout of REV from the
# shared bare repo into its own dir (optionally overlay the rsynced dirty tree),
# then run SCRIPT. Each job has a private dir, so concurrent jobs never collide.
set -uo pipefail
JOB=\$1 REV=\$2 DIRTY=\$3; shift 3
D=/srv/rk/jobs/\$JOB; mkdir -p \$D/out; touch /srv/rk/last-activity
git clone -q --shared --no-checkout /srv/rk/repo.git \$D/src 2>/dev/null; git -C \$D/src checkout -q "\$REV" || exit 97
if [[ \$DIRTY == 1 ]]; then rsync -a \$D/dirty/ \$D/src/ || exit 97; fi
echo "[rk-job] \$JOB rev=\$(git -C \$D/src rev-parse --short HEAD)\$([[ \$DIRTY == 1 ]] && echo -dirty) host=\$(hostname) nproc=\$(nproc) script=\$*"
IMG=\${RK_IMAGE:-rk-arch}
# Admission control: at most RK_SLOTS (default 3/8 of vCPUs, override via
# /srv/rk/slots) jobs run at once; others wait for a slot so the host never
# thrashes. Long background jobs (fuzz, A/B, bench, diff) get low CPU weight.
SLOTS=\${RK_SLOTS:-\$(cat /srv/rk/slots 2>/dev/null || echo \$(( \$(nproc) * 3 / 8 )))}
mkdir -p /srv/rk/slot; T0=\$(date +%s)
while :; do for i in \$(seq 1 \$SLOTS); do exec 9>/srv/rk/slot/\$i; flock -n 9 && break 2; done; sleep 2; done
echo "[rk-job] \$JOB slot=\$i/\$SLOTS queued=\$(( \$(date +%s) - T0 ))s"
SHARES=1024; [[ "\$*" =~ syz|qab|qbench|fuzz|soak|diff-linux ]] && SHARES=256
if [[ \$IMG == rk-kani ]] && ! docker image inspect rk-kani >/dev/null 2>&1; then
  echo "[rk-job] building rk-kani image (first use, ~10 min)"
  docker build -q -t rk-kani -f /srv/rk/Dockerfile.kani /srv/rk || exit 98
fi
docker run --cpu-shares \$SHARES --rm --name "rk-\$JOB" --init --network host --device /dev/kvm -u 1000:1000 --group-add "\$(stat -c %g /dev/kvm)" \\
  -v /srv/rk:/srv/rk -v /srv/rk/cargo-registry:/home/rk/.cargo/registry -w \$D/src \\
  -e JOB_OUT=\$D/out -e CARGO_TERM_COLOR=never -e CARGO_NET_OFFLINE -e RELEASE -e BIOS_FEATURES -e AWS_METAL_TYPE -e KANI_JOBS \$IMG "\$@"; rc=\$?
touch /srv/rk/last-activity
echo "[rk-job] \$JOB rc=\$rc"; exit \$rc
EOS
chmod 755 /usr/local/bin/rk-idle-check /usr/local/bin/rk-job.new && mv -f /usr/local/bin/rk-job.new /usr/local/bin/rk-job
cat > /etc/systemd/system/rk-idle.service <<'EOS'
[Service]
Type=oneshot
ExecStart=/usr/local/bin/rk-idle-check
EOS
cat > /etc/systemd/system/rk-idle.timer <<'EOS'
[Timer]
OnBootSec=5min
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
EOS
touch /srv/rk/last-activity; chown ubuntu /srv/rk/last-activity; chmod 666 /srv/rk/last-activity
systemctl daemon-reload; systemctl enable --now rk-idle.timer
touch /srv/rk/ready
EOF
}

wait_ssh() {
  local ip=$1
  if [[ -z "$ip" || "$ip" == None ]]; then log "refusing wait_ssh: empty runner IP"; return 1; fi
  for _ in $(seq 1 90); do
    ssh -n "${SSH_OPTS[@]}" ubuntu@"$ip" 'test -f /srv/rk/ready && { touch /srv/rk/last-activity || true; }' 2>/dev/null && return 0
    sleep 10
  done
  log "runner $ip not ready after 15 min"; return 1
}

up() {
  local iid state ip
  # Serialize find-or-launch across agents on this machine (one shared runner).
  exec 9>"${TMPDIR:-/tmp}/rk-$ROLE.lock"; flock 9
  local found
  found=$(find_instance) || return 2
  read -r iid state ip <<<"$found" || true
  ensure_sg >/dev/null
  if [[ -z "${iid:-}" && "${RK_NO_LAUNCH:-0}" == 1 ]]; then
    # Callers that need an existing runner's state (job dirs) must not get a
    # fresh, empty instance silently.
    log "no $ROLE runner and RK_NO_LAUNCH=1: not launching one"; return 3
  fi
  if [[ -z "${iid:-}" ]]; then
    local sg ami exp
    sg=$(ensure_sg)
    ami=$(aws ec2 describe-images --region "$REGION" --owners 099720109477 \
      --filters 'Name=name,Values=ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*' \
      --query 'sort_by(Images,&CreationDate)[-1].ImageId' --output text)
    exp=$(( $(date +%s) + TTL_SECS ))
    iid=$(aws ec2 run-instances --region "$REGION" --image-id "$ami" --instance-type "$TYPE" \
      --cpu-options NestedVirtualization=enabled \
      --security-group-ids "$sg" --instance-initiated-shutdown-behavior stop \
      --user-data "$(userdata)" \
      --block-device-mappings "DeviceName=/dev/sda1,Ebs={VolumeSize=$DISK_GIB,VolumeType=gp3,Iops=6000,Throughput=500,DeleteOnTermination=true}" \
      --tag-specifications "ResourceType=instance,Tags=[{Key=rk:test,Value=framekernel},{Key=rk:role,Value=$ROLE},{Key=rk:expires,Value=$exp},{Key=Name,Value=fk-$ROLE}]" \
      --query 'Instances[0].InstanceId' --output text)
    if [[ ! "$iid" =~ ^i-[0-9a-f]+$ ]]; then
      log "run-instances returned no instance id (got '${iid:-}'); aborting"; return 4
    fi
    log "launched $iid ($TYPE, nested virt, expires $(date -d @"$exp" +%FT%T))"
    setsid nohup "$ROOT/scripts/aws-ttl-guard.sh" "$REGION" "$iid" "$exp" "" "" >/dev/null 2>&1 </dev/null &
  elif [[ "$state" == stopped || "$state" == stopping ]]; then
    aws ec2 wait instance-stopped --region "$REGION" --instance-ids "$iid"
    aws ec2 start-instances --region "$REGION" --instance-ids "$iid" >/dev/null
    log "starting stopped runner $iid"
  fi
  aws ec2 wait instance-running --region "$REGION" --instance-ids "$iid"
  # Server-side idle guard: the local aws-ttl-guard dies with this shell, so
  # also let CloudWatch stop the runner after 1h under 2% CPU. Idempotent.
  aws cloudwatch put-metric-alarm --region "$REGION" --alarm-name "fk-cloud-qemu-idle-stop-$iid" \
    --namespace AWS/EC2 --metric-name CPUUtilization --dimensions Name=InstanceId,Value="$iid" \
    --statistic Average --period 300 --evaluation-periods 12 --threshold 2 \
    --comparison-operator LessThanThreshold --treat-missing-data notBreaching \
    --alarm-actions "arn:aws:automate:$REGION:ec2:stop" >/dev/null \
    || log "warning: could not install idle-stop alarm for $iid"
  ip=$(aws ec2 describe-instances --region "$REGION" --instance-ids "$iid" \
       --query 'Reservations[0].Instances[0].PublicIpAddress' --output text) || ip=
  flock -u 9
  if [[ -z "$ip" || "$ip" == None ]]; then log "runner $iid has no public IP; aborting"; return 5; fi
  wait_ssh "$ip"
  echo "$ip"
}

cmd="${1:-}"
case "$cmd" in
  ""|-h|--help) sed -n 2,22p "$0"; exit 0 ;;
  up) up; exit ;;
  status) find_instance; exit ;;
  ssh) shift; ip=$(up) || exit $?; exec ssh "${SSH_OPTS[@]}" ubuntu@"$ip" "$@" ;;
  stop|terminate)
    found=$(find_instance) || exit 2
    read -r iid _ <<<"$found"; [[ -n "${iid:-}" ]] || { log "no runner"; exit 0; }
    aws ec2 "$cmd"-instances --region "$REGION" --instance-ids "$iid" >/dev/null; log "$cmd $iid"; exit 0 ;;
esac

DIRTY=0; REV=HEAD
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --dirty) DIRTY=1; shift ;;
    --rust) JOB_RUST=$2; shift 2 ;;
    --rev) REV=$2; shift 2 ;;
    *) log "unknown flag $1"; exit 2 ;;
  esac
done
[[ $# -ge 1 ]] || { log "missing <script>"; exit 2; }
SHA=$(git -C "$ROOT" rev-parse --verify "$REV^{commit}")
# Kani on justrust hosted (96-core pool) instead of queueing on this 8-core
# runner. Checks the exact commit from a cached clean export. RK_KANI_HOSTED=0
# keeps the old path.
if [[ "$1" == scripts/kani-harness.sh && "${RK_KANI_HOSTED:-1}" != 0 && $DIRTY == 0 ]] && command -v justrust >/dev/null; then
  crate=$2; hargs=(); for h in "${@:3}"; do hargs+=(--harness "$h"); done
  EXP="${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/rk-kani-export/$SHA"
  if [[ ! -f "$EXP/.ok" ]]; then
    mkdir -p "${EXP%/*}"; TMPX=$(mktemp -d "$EXP.XXXX")
    git -C "$ROOT" archive "$SHA" | tar -x -C "$TMPX"; touch "$TMPX/.ok"
    mv -T "$TMPX" "$EXP" 2>/dev/null || true
  fi
  log "kani $crate ${*:3} at $SHA on justrust hosted (RK_KANI_HOSTED=0 for the runner)"
  cd "$EXP" && JUSTRUST_KANI_HARNESS_GB="${JUSTRUST_KANI_HARNESS_GB:-6}" exec justrust verify -p "$crate" --lib --output-format terse -Z stubbing "${hargs[@]}"
fi
JOB="$(date -u +%Y%m%dT%H%M%S)-${USER:-u}-${JCODE_SESSION_NAME:-$$}-$RANDOM"
ip=$(up)
RS=(ssh "${SSH_OPTS[@]}")
# Push every local branch/tag ref plus the job commit into a per-job ref so
# concurrent pushes from several agents never fight over one ref name.
export GIT_SSH_COMMAND="ssh ${SSH_OPTS[*]}"
retry git -C "$ROOT" push -q --force "ubuntu@$ip:/srv/rk/repo.git" "$SHA:refs/jobs/$JOB"
# qbench-style jobs take extra revs as args; push those too when they resolve.
for a in "${@:2}"; do
  s=$(git -C "$ROOT" rev-parse -q --verify "$a^{commit}" 2>/dev/null) || continue
  git -C "$ROOT" push -q --force "ubuntu@$ip:/srv/rk/repo.git" "$s:refs/jobs/$JOB-$s" || true
done
if (( DIRTY )); then
  # Tracked + untracked (not ignored) files; skip untracked files over 20 MB
  # (stray diagnostics dumps would otherwise crawl over the uplink).
  FL=$(mktemp)
  (cd "$ROOT" && { git ls-files -z -c; git ls-files -z -o --exclude-standard | while IFS= read -r -d '' f; do
     if [[ -f "$f" ]] && (( $(stat -c %s "$f") > 20000000 )); then log "--dirty: skipping large untracked $f"; else printf '%s\0' "$f"; fi
   done; }) > "$FL"
  retry rsync -a --mkpath --from0 --files-from="$FL" -e "ssh ${SSH_OPTS[*]}" "$ROOT/" "ubuntu@$ip:/srv/rk/jobs/$JOB/dirty/"
  rm -f "$FL"
fi
log "job $JOB on $ip: $*"
# Free disk first: drop src/ of finished jobs (keeps out/), see rk-prune.sh.
"${RS[@]}" ubuntu@"$ip" bash -s -- /srv/rk/jobs < "$ROOT/scripts/rk-prune.sh" || true
set +e
# --rust VER / JOB_RUST=VER: per-job toolchain (cached on the runner); the
# image's pinned toolchain is only the default.
WRAP=(); [[ -n "${JOB_RUST:-}" ]] && WRAP=(scripts/cloud-rust-wrap.sh "$JOB_RUST")
# Bench knobs set by the caller must reach the job (they were silently dropped:
# FORKRSS_N=30 ran at the default). Allowlist: SAMPLES, N, *_N, *_SAMPLES,
# *_SIZES, *_BENCH, *_ITERS, *_RSS_MB, *_REPEATS. Passed as `env K=V` in front of
# the job argv, so it works with any rk-job version already baked into a runner.
# Full console of every job (incl. QEMU serial) is kept locally so
# intermittent panics stay diagnosable even when the job writes no $JOB_OUT.
mkdir -p "$ROOT/target/cloud-qemu/$JOB"; CONSOLE="$ROOT/target/cloud-qemu/$JOB/console.log"
FWD=()
while IFS= read -r k; do
  [[ "$k" =~ ^(SAMPLES|N|[A-Z][A-Z0-9_]*_(N|SAMPLES|SIZES|BENCH|ITERS|RSS_MB|REPEATS))$ ]] || continue
  [[ "${!k}" =~ ^[A-Za-z0-9_.,:\ =-]*$ ]] || { log "refusing to forward $k: unsafe value"; exit 2; }
  FWD+=("$k=${!k}")
done < <(compgen -e | sort)
(( ${#FWD[@]} )) && { log "forwarding env: ${FWD[*]}"; WRAP=(env "${FWD[@]}" "${WRAP[@]}"); }
"${RS[@]}" ubuntu@"$ip" RK_IMAGE="${RK_IMAGE:-rk-arch}" KANI_JOBS="${KANI_JOBS:-}" BIOS_FEATURES="${BIOS_FEATURES:-}" AWS_METAL_TYPE="${AWS_METAL_TYPE:-}" RELEASE="${RELEASE:-}" bash /usr/local/bin/rk-job "$JOB" "$SHA" "$DIRTY" "${WRAP[@]@Q}" "$@" 2>&1 | tee "$CONSOLE"
rc=${PIPESTATUS[0]}
set -e
# Mark the job finished for rk-prune.sh (also covers runners whose rk-job predates it).
"${RS[@]}" ubuntu@"$ip" "test -d /srv/rk/jobs/$JOB/out && echo $rc > /srv/rk/jobs/$JOB/out/rc" || true
mkdir -p "$ROOT/target/cloud-qemu/$JOB"
rsync -a -e "ssh ${SSH_OPTS[*]}" "ubuntu@$ip:/srv/rk/jobs/$JOB/out/" "$ROOT/target/cloud-qemu/$JOB/" 2>/dev/null || true
# A clean run-qemu.sh pass is a full guest gate: record it (by tree) in the
# launching checkout's .git for safe-push --sha.
if [[ $rc == 0 && $DIRTY == 0 && "$1" == scripts/run-qemu.sh ]]; then
  G="$(git -C "$ROOT" rev-parse --path-format=absolute --git-common-dir)/rk-gates"; mkdir -p "$G"
  T=$(git -C "$ROOT" rev-parse "$SHA^{tree}")
  printf 'run-qemu pass %s tree=%s job=%s at=%s\n' "$SHA" "$T" "$JOB" "$(date -u +%FT%TZ)" >> "$G/$T"
fi
log "job $JOB rc=$rc (outputs: target/cloud-qemu/$JOB/)"
exit $rc
}
