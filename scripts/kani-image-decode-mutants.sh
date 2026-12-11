#!/usr/bin/env bash
# Kani gate for the snapshot IMPORT decoders (image_io/kani_proofs.rs):
# hostile image bytes never panic and accepted records keep the restore
# invariants. Base must pass; every mutant must be KILLED.
# Mutants run on a scratch `git archive` copy (scripts/lib/mutant-scratch.sh).
# usage: RK_IMAGE=rk-kani KANI_JOBS=1 scripts/cloud-qemu.sh --mem64 --dirty scripts/kani-image-decode-mutants.sh
# IMGMUT_N=k[,k..] runs only those mutants (1-based) and skips the base run.
set -u
source "$(dirname "${BASH_SOURCE[0]}")/lib/mutant-scratch.sh"
mutant_scratch_enter
IO=crates/kernel/src/linux_abi/tasks/live_snapshot/image_io.rs
IP=crates/kernel/src/image_parse.rs
HS=(prove_image_rd_reader_never_overreads prove_zombies_from_blob_rejects_malformed
    prove_regs_from_blob_user_only prove_epoll_watch_rows_fit_item
    prove_fd_records_index_in_bounds)
args=(); for h in "${HS[@]}"; do args+=(--harness "$h"); done
cp "$IO" io.orig; cp "$IP" ip.orig
L="$MUTANT_SCRATCH/logs"; mkdir -p "$L"
run() { local log=$1; shift; cargo kani -p kernel --lib --output-format terse -Z stubbing "$@" >"$log" 2>&1; }
rc=0
if [ -z "${IMGMUT_N:-}" ]; then
  if run "$L/base.log" "${args[@]}"; then echo "BASE OK"; else echo "BASE FAIL"; grep -v "phased out" "$L/base.log" | tail -30; exit 1; fi
fi
i=0
mut() { # name harness file old new (only the killing harness reruns)
  i=$((i+1)); [ -n "${IMGMUT_N:-}" ] && [[ ",$IMGMUT_N," != *",$i,"* ]] && return
  cp io.orig "$IO"; cp ip.orig "$IP"
  python3 - "$3" "$4" "$5" <<'PY' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p,a,b=sys.argv[1:]; s=open(p).read()
assert s.count(a)==1, a; s=s.replace(a,b,1); open(p,'w').write(s)
PY
  if run "$L/$1.log" --harness "$2"; then echo "$1 SURVIVED"; rc=1; else echo "$1 KILLED"; fi
}
mut rd_unchecked_word prove_image_rd_reader_never_overreads "$IO" 'let s = self.b.get(self.i..self.i.checked_add(8)?)?;' 'let s = &self.b[self.i..self.i + 8];'
mut rd_bytes_ignores_max prove_image_rd_reader_never_overreads "$IO" '        if n > max {
            return None;
        }
        let s = self.b.get' '        let s = self.b.get'
mut regs_kernel_rip prove_regs_from_blob_user_only "$IO" '    if !privilege::is_user_return_rip(rip)
        ||' '    if'
mut regs_kernel_gs prove_regs_from_blob_user_only "$IO" '    if !privilege::is_user_fs_base(gs) {' '    if false {'
mut zombies_trailing_bytes prove_zombies_from_blob_rejects_malformed "$IO" '    r.done().then_some(out)
}

/// Boxed' '    Some(out)
}

/// Boxed'
mut zombie_vpid_zero prove_zombies_from_blob_rejects_malformed "$IP" 'parent < nprocs as u64 && vpid != 0 &&' 'parent < nprocs as u64 &&'
mut pair_watch_high_bits prove_epoll_watch_rows_fit_item "$IO" 'events & !(0x80002005) == 0' 'events & !(0x1_8000_2005) == 0'
mut event_watch_level_max prove_epoll_watch_rows_fit_item "$IO" '            level < u64::MAX && (reported' '            (reported'
mut fd_rec_off_by_one prove_fd_records_index_in_bounds "$IP" 'let in_table = fd < max as u64;' 'let in_table = fd <= max as u64;'
mut file_acc_mode_wide prove_fd_records_index_in_bounds "$IP" 'flags < 32 && flags / 4 <= 4 && off <= i64::MAX' 'flags < 32 && flags / 4 <= 7 && off <= i64::MAX'
exit $rc
