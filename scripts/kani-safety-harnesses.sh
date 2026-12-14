#!/usr/bin/env bash
# Replay gate for standalone Kani harnesses that no mutant gate already runs
# (snapshot/RNG/quota/CoW/decoder proofs). Each must VERIFY; exit 1 otherwise.
# usage: RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 scripts/kani-safety-harnesses.sh
#   (or locally with cargo-kani installed). Add new harnesses to the lists.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"
KERNEL=(
  linux_abi::tasks::prove_ap_retry_never_replays_entry
  linux_abi::tasks::lease::prove_record_signal_keys
  linux_abi::tasks::lease::prove_returned_thread_image
  linux_abi::tasks::lease::prove_departure_preserves_refusal
  linux_abi::tasks::lease::prove_trap_merge_consumes_only_own_slot
  linux_abi::tasks::lease::prove_two_round_lease_slot
  linux_abi::tasks::lease::prove_take_saved_projection
  signal::prove_pending_dequeue_exact
  signal::prove_next_delivery_exact
  elf::at_random_proofs::prove_at_random_is_drawn_entropy
  rng::reseed_proofs::prove_seed_wipe_summary_exact
  rng::reseed_proofs::prove_every_generator_reseeded_after_copy
  rng::reseed_proofs::prove_partial_seed_revokes_output
  clock_resync::boot_proofs::prove_import_boottime_never_regresses
  inet::kani_proofs::prove_parse_sockaddr_total_and_exact
  linux_abi::unix_sys::kani_proofs::prove_parse_sockaddr_un_total_and_bounded
  quota::kani_proofs::prove_spawn_attempt_conserves_every_path
)
HAL=(
  syscall::proofs::prove_resume_plan_matches_sysret_validation
  ena::proofs::prove_ena_doorbell_admission
  ena::proofs::prove_ena_doorbell_byte_separation
  nvme::claim_proofs::prove_nvme_claim_peer_bits
  pci::proofs::prove_msix_enable_only_sets_enable_and_mask
  pci::proofs::prove_msix_unmask_preserves_enable
  ena::proofs::prove_ena_endpoint_snapshot
  ena::proofs::prove_ena_stage_prefix
  ena::proofs::prove_ena_reset_sequence
  ena::proofs::prove_ena_probe_release
  ena::proofs::prove_ena_probe_reset_transfer
  proofs::kani_proofs::prove_ena_probe_rejects_non_ena_devices
  rng::proofs::prove_seed_wipe_preserves_guards
  idle_timer::cost_proofs::cost_bsp_idle_zero_ticks_deadline_met
  paging::stale_proofs::stale_leaf_never_reclaimed_early
  paging::mapping_proofs::prove_cow_break_never_exposes_shared_frame
  cow_fork_race::prove_cow_break_vs_fork_race
  cow_fork_race::mutant_cow_install_skips_unshare
  cow_fork_race::mutant_cow_install_skips_share_recheck
  paging::mapping_proofs::prove_cow_break_races_fork_safely
  paging::mapping_proofs::prove_cow_break_vs_fork_race_never_writable_shared
  paging::mapping_proofs::prove_shm_leaves_never_cow_marked
  paging::mapping_proofs::prove_protect_keeps_shm_leaf_shared
  paging::mapping_proofs::prove_protect_range_never_makes_shared_leaf_writable
  boot::mem_quota_kani::prove_mem_quota_only_from_boot_only_variable
  percpu::coresched_induct::proofs::prove_coresched_inv_boot
  percpu::coresched_induct::proofs::prove_coresched_inv_step
  percpu::coresched_induct::proofs::prove_coresched_exit_releases_claim
  boot::efi_map_kani::prove_efi_memory_map_parser_bounded
  acpi::proofs::prove_madt_parser_panic_free_and_bounded
  acpi::proofs::root_table_entries_match_complete_words
)
logs=$(mktemp -d "${TMPDIR:-/tmp}/rk-kani-receipt.XXXXXXXX") || exit 1
echo "Kani receipts: $logs"
rc=0
run() { # crate harness...
  local crate=$1; shift; local a=()
  for h in "$@"; do a+=(--harness "$h"); done
  cargo kani -p "$crate" --lib --exact --output-format terse -Z stubbing "${a[@]}" 2>&1 | tee "$logs/$crate.log" || rc=1
  python3 scripts/check-kani-receipt.py "$logs/$crate.log" "$@" || rc=1
}
run kernel "${KERNEL[@]}"
run hal "${HAL[@]}"
[ $rc = 0 ] && echo "kani-safety-harnesses: all verified" || echo "kani-safety-harnesses: FAILURES"
exit $rc
