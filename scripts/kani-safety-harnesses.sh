#!/usr/bin/env bash
# Replay gate for standalone Kani harnesses that no mutant gate already runs
# (snapshot/RNG/quota/CoW/decoder proofs). Each must VERIFY; exit 1 otherwise.
# usage: RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 scripts/kani-safety-harnesses.sh
#   (or locally with cargo-kani installed). Add new harnesses to the lists.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"
KERNEL=(
  prove_at_random_is_drawn_entropy
  prove_every_generator_reseeded_after_copy
  prove_import_boottime_never_regresses
  prove_parse_sockaddr_total_and_exact
  prove_parse_sockaddr_un_total_and_bounded
  prove_spawn_attempt_conserves_every_path
)
HAL=(
  idle_timer::cost_proofs::cost_bsp_idle_zero_ticks_deadline_met
  prove_cow_break_never_exposes_shared_frame
  prove_mem_quota_only_from_boot_only_variable
  prove_coresched_inv_boot
  prove_coresched_inv_step
  prove_coresched_exit_releases_claim
  prove_efi_memory_map_parser_bounded
  prove_madt_parser_panic_free_and_bounded
  root_table_entries_match_complete_words
)
rc=0
run() { # crate harness...
  local crate=$1; shift; local a=()
  for h in "$@"; do a+=(--harness "$h"); done
  cargo kani -p "$crate" --lib --output-format terse -Z stubbing "${a[@]}" || rc=1
}
run kernel "${KERNEL[@]}"
run hal "${HAL[@]}"
[ $rc = 0 ] && echo "kani-safety-harnesses: all verified" || echo "kani-safety-harnesses: FAILURES"
exit $rc
