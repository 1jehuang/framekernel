#!/usr/bin/env bash
# Replay gate for standalone Kani harnesses that no mutant gate already runs
# (snapshot/RNG/quota/CoW/decoder proofs). Each must VERIFY; exit 1 otherwise.
# usage: RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 scripts/kani-safety-harnesses.sh
#   (or locally with cargo-kani installed). Add new harnesses to the lists.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"
KERNEL=(
  prove_trap_merge_consumes_only_own_slot
  prove_two_round_lease_slot
  prove_take_saved_projection
  prove_pending_dequeue_exact
  prove_next_delivery_exact
  prove_at_random_is_drawn_entropy
  prove_seed_wipe_summary_exact
  prove_every_generator_reseeded_after_copy
  prove_partial_seed_revokes_output
  prove_import_boottime_never_regresses
  prove_parse_sockaddr_total_and_exact
  prove_parse_sockaddr_un_total_and_bounded
  prove_spawn_attempt_conserves_every_path
)
HAL=(
  prove_ena_doorbell_admission
  prove_ena_doorbell_byte_separation
  prove_nvme_claim_peer_bits
  prove_msix_enable_only_sets_enable_and_mask
  prove_msix_unmask_preserves_enable
  prove_ena_endpoint_snapshot
  prove_ena_stage_prefix
  prove_ena_probe_release
  prove_ena_probe_reset_transfer
  prove_ena_probe_rejects_non_ena_devices
  prove_seed_wipe_preserves_guards
  idle_timer::cost_proofs::cost_bsp_idle_zero_ticks_deadline_met
  prove_cow_break_never_exposes_shared_frame
  cow_fork_race::prove_cow_break_vs_fork_race
  cow_fork_race::mutant_cow_install_skips_unshare
  cow_fork_race::mutant_cow_install_skips_share_recheck
  prove_cow_break_races_fork_safely
  prove_cow_break_vs_fork_race_never_writable_shared
  prove_shm_leaves_never_cow_marked
  prove_protect_keeps_shm_leaf_shared
  prove_protect_range_never_makes_shared_leaf_writable
  prove_mem_quota_only_from_boot_only_variable
  prove_coresched_inv_boot
  prove_coresched_inv_step
  prove_coresched_exit_releases_claim
  prove_efi_memory_map_parser_bounded
  prove_madt_parser_panic_free_and_bounded
  root_table_entries_match_complete_words
)
logs=$(mktemp -d "${TMPDIR:-/tmp}/rk-kani-receipt.XXXXXXXX") || exit 1
echo "Kani receipts: $logs"
rc=0
run() { # crate harness...
  local crate=$1; shift; local a=()
  for h in "$@"; do a+=(--harness "$h"); done
  cargo kani -p "$crate" --lib --output-format terse -Z stubbing "${a[@]}" 2>&1 | tee "$logs/$crate.log" || rc=1
  python3 scripts/check-kani-receipt.py "$logs/$crate.log" "$@" || rc=1
}
run kernel "${KERNEL[@]}"
run hal "${HAL[@]}"
[ $rc = 0 ] && echo "kani-safety-harnesses: all verified" || echo "kani-safety-harnesses: FAILURES"
exit $rc
