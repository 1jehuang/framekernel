#!/usr/bin/env bash
# Rehearsal part 2 (runner HOST, via `cloud-qemu.sh ssh`, launched by
# scripts/rehearse-4way.sh): run the rendered EC2 user-data of the Linux,
# gVisor and Firecracker baselines (part 1 output dir) unchanged except for
# three host-local substitutions, each asserted: the data volume is a loop
# device of the same image, output goes to a log instead of /dev/kmsg+ttyS0,
# and `shutdown -h now` becomes `true`. Each runs in its own privileged
# amazonlinux:2023 container (the metal AMI's distro) with /dev/kvm and the
# host docker socket (CRIU row). Paths under /rk0 move to the job dir so the
# CRIU container's bind mounts resolve on the host.
# usage: rehearse-4way-host.sh OUT_DIR
set -uo pipefail
O=$(realpath "$1"); cd "$O"
ok=1
run_one() { # name
  local n=$1 ud="$O/$1.ud" img="$O/$1.ud.img" loop w="$O/$1.w"
  sudo rm -rf "$w"; mkdir -p "$w"
  loop=$(sudo losetup -f --show -r "$img") || { echo "[rehearse-host] $n: losetup failed"; return 1; }
  local s="$O/$n.local.sh"
  sed -e "s#^exec > >(tee /dev/kmsg /dev/ttyS0) 2>&1\$#:#" \
      -e "s#^DEV=\$(lsblk .*#DEV=$loop#" \
      -e "s#shutdown -h now#true#" \
      -e "s#/rk0#$w/rk0#g" "$ud" > "$s"
  for p in 'exec > >(tee' 'lsblk' 'shutdown'; do
    grep -q "$p" "$s" && { echo "[rehearse-host] $n: substitution failed ($p)"; sudo losetup -d "$loop"; return 1; }
  done
  echo "[rehearse-host] $n: start $(date -u +%T) dev=$loop"
  sudo docker run --rm --name "rk-rehearse-$n-$$" --privileged --cgroupns=host --network host -v /dev:/dev \
    -v /var/run/docker.sock:/var/run/docker.sock -v "$O:$O" amazonlinux:2023 bash -c \
    "dnf install -y -q --allowerasing tar gzip bzip2 util-linux procps-ng python3 e2fsprogs findutils coreutils docker >/dev/null || { echo '[rehearse-host] dnf install failed'; exit 1; }; bash $s; echo '[rehearse-host] last /tmp/err:'; tail -5 /tmp/err 2>/dev/null" \
    > "$O/$n.raw.log" 2>&1
  echo "[rehearse-host] $n: exit $? $(date -u +%T)"
  sudo losetup -d "$loop"; sudo rm -rf "$w"
}
# Keep the runner's idle power-off timer from firing mid-rehearsal.
( while sleep 60; do touch /srv/rk/last-activity; done ) & K=$!
trap 'kill $K 2>/dev/null; sudo docker rm -f rk-rehearse-linux-$$ rk-rehearse-gvisor-$$ rk-rehearse-fc-$$ >/dev/null 2>&1' EXIT
run_one linux & a=$!; run_one gvisor & b=$!; run_one fc & c=$!
wait $a $b $c
# Same filtering as the launchers' console emit().
grep -aE "\[(linux-bench|linux-snap|snap-bench-host)\]" linux.raw.log | sed -E 's/^.*(\[(linux-bench|linux-snap|snap-bench-host)\])/\1/' > linux.log
for n in gvisor fc; do
  grep -aE "\[(gvisor|fc|snap-bench-host)[a-z-]*\]" $n.raw.log | sed -E 's/^.*(\[(gvisor|fc|snap-bench-host)[a-z-]*\])/\1/' > $n.log
done
grep -q '\[linux-bench\] done' linux.log || { echo "[rehearse-host] linux: no done line"; ok=0; }
grep -q '\[gvisor-baseline\] done' gvisor.raw.log || { echo "[rehearse-host] gvisor: no done line"; ok=0; }
grep -q '\[fc-baseline\] done' fc.raw.log || { echo "[rehearse-host] fc: no done line"; ok=0; }
(( ok ))
