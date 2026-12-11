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
    prove_fd_records_index_in_bounds prove_state_check_total prove_thread_blob_tid_total
    prove_thread_rec_check_total prove_obj_header_total
    prove_fd_blob_header_total prove_fd_blob_records_total
    prove_fd_refs_resolve_in_image prove_reserve_tids_rejects_duplicates)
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
mut fdref_any_kind prove_fd_refs_resolve_in_image "$IO" '(*kinds.get(i)? == want).then_some(i)' 'kinds.get(i).map(|_| i)'
mut fdref_orphan_file_kind prove_fd_refs_resolve_in_image "$IO" 'Some(at(y >> 1, OBJ_FILE)?)' 'Some(at(y >> 1, OBJ_ORPHAN)?)'
mut fdref_pair_side prove_fd_refs_resolve_in_image "$IO" 'FD_PAIR if y < 2 => [Some' 'FD_PAIR if y < 3 => [Some'
mut fdref_unknown_kind prove_fd_refs_resolve_in_image "$IO" '        _ => return None,
    })
}' '        _ => [None, None],
    })
}'
mut tids_dup_ignored prove_reserve_tids_rejects_duplicates "$IO" '        } else if !claim(tid as i64) {' '        } else if !claim(tid as i64) && false {'
mut tids_leader_twice prove_reserve_tids_rejects_duplicates "$IO" '            if core::mem::replace(&mut leader_seen, true) {' '            if false {'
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
mut state_handler_kernel prove_state_check_total "$IO" '        if !(h <= 1 || privilege::is_user_return_rip(h)) || !code(r) {' '        if !code(r) {'
mut state_pgid_zero prove_state_check_total "$IO" '        if !(1..=i32::MAX as u64).contains(&group) {' '        if group > i32::MAX as u64 {'
mut tid_zero prove_thread_blob_tid_total "$IO" '    (1..=i32::MAX as u64).contains(&tid).then_some(tid)' '    (tid <= i32::MAX as u64).then_some(tid)'
mut tid_unchecked_mul prove_thread_blob_tid_total "$IO" 'Some(r) => r.checked_mul(n)?.checked_add(8)?,' 'Some(r) => r * n + 8,'
mut thread_futex_unaligned prove_thread_rec_check_total "$IO" '1 if uaddr % 4 == 0 && uaddr != 0 && user(uaddr)' '1 if uaddr != 0 && user(uaddr)'
mut thread_short_rec prove_thread_rec_check_total "$IO" 'let hdr = rec.get(..THREAD_WORDS * 8)?;' 'let hdr = rec;'
mut thread_sigkill_blockable prove_thread_rec_check_total "$IO" '        sig_blocked: w(5) & !((1 << (9 - 1)) | (1 << (19 - 1))),' '        sig_blocked: w(5),'
mut obj_skips_kind_check prove_obj_header_total "$IO" '    Some((ip::obj_kind(k, a, bb, c, data.is_empty())?, a, bb, c, data))' '    Some((k, a, bb, c, data))'
mut fd_path_relative prove_fd_blob_records_total "$IO" "    (s.starts_with('/') && !s.contains('\\0')).then_some(s)" "    (!s.contains('\\0')).then_some(s)"
mut fd_count_unbounded prove_fd_blob_header_total "$IO" '    (n <= MAX_FDS).then_some((cwd, n))' '    Some((cwd, n))'
exit $rc
