#!/usr/bin/env bash
# Safe plumbing push for the shared checkout.
# Builds a commit on top of the CURRENT origin/main that changes ONLY the
# listed paths (taken from the working tree), shows the diff stat, and pushes.
# Never touches HEAD, the shared index, or other files.
#
# usage: scripts/safe-push.sh -m "message" path [path...]
#        add --dry-run to build and show the commit without pushing.
#        --since REV  (REQUIRED) the origin rev your edits started from. For
#        any listed path that origin changed after REV, your edits are
#        3-way merged (git merge-file) onto origin's current version instead
#        of overwriting it. Conflicts abort the push.
#        --allow-delete  permit removing files or >200 lines from one file.
#        --allow-revert  permit a change that undoes recent commits (see
#        scripts/stale-guard.py: refuses trees that drop most of a recent
#        commit's new lines and bring back the lines it replaced, the
#        stale-tree overwrite of 9517e9e, 72ca6bd, 2c31e99, b66c11e).
#
# usage: scripts/safe-push.sh --sha COMMIT [--tree TREE] [--dry-run] [--allow-delete]
#        Push an already-built (and gated) commit as-is, never reading the
#        worktree. COMMIT must have exactly one parent == current origin/main
#        (rebase and re-gate if main moved) and, with --tree, that exact tree.
#        Gate: COMMIT's tree must have a record in .git/rk-gates/<tree>, written
#        by scripts/guest-check.sh COMMIT (build-only, seconds; docs-only
#        commits skip the build) or a clean `cloud-qemu.sh --rev COMMIT
#        scripts/run-qemu.sh`. Path mode runs guest-check on the commit it
#        builds. --no-gate "reason" skips it (logged to rk-gates/BYPASS).
set -euo pipefail
# gate_ok COMMIT: guest-build gate recorded for COMMIT's tree?
gate_ok() {
  local g t; g="$(git rev-parse --path-format=absolute --git-common-dir)/rk-gates"; t=$(git rev-parse "$1^{tree}")
  if [ -n "$nogate" ]; then mkdir -p "$g"; echo "BYPASS $1 tree=$t by=${USER:-?}/${JCODE_SESSION_NAME:-?} reason=$nogate at=$(date -u +%FT%TZ)" >> "$g/BYPASS"; echo "gate bypassed: $nogate"; return 0; fi
  [ -n "$(grep -v '^ir-gate ' "$g/$t" 2>/dev/null)" ] && { echo "gate: $(grep -v '^ir-gate ' "$g/$t" | tail -1)"; return 0; }
  return 1
}
# Pushes touching interrupt remapping / MSI / NVMe IRQ paths also need
# scripts/ir-gate.sh (VT-d + AMD-Vi IR boots on the cloud runner, ~1 min).
IR_GATE_PATHS='^(crates/hal/src/(iommu|ivrs|irq|nvme|msi)[^/]*\.rs|scripts/(run-qemu[^/]*|ir-gate)\.sh)$'
ir_gate_needed() { git diff --name-only "$1" "$2" | grep -qE "$IR_GATE_PATHS"; }
ir_gate_ok() {
  local g t; g="$(git rev-parse --path-format=absolute --git-common-dir)/rk-gates"; t=$(git rev-parse "$1^{tree}")
  [ -n "$nogate" ] && return 0
  grep -q '^ir-gate pass' "$g/$t" 2>/dev/null && { echo "ir-gate: $(grep '^ir-gate pass' "$g/$t" | tail -1)"; return 0; }
  return 1
}
nogate=""; msg=""; dry=0; allowdel=0; allowrev=0; since=""; paths=(); sha=""; wanttree=""
while [ $# -gt 0 ]; do
  case "$1" in
    --sha) sha="$2"; shift 2 ;;
    --tree) wanttree="$2"; shift 2 ;;
    -m) msg="$2"; shift 2 ;;
    --dry-run) dry=1; shift ;;
    --no-gate) nogate="$2"; shift 2 ;;
    --since) since="$2"; shift 2 ;;
    --allow-delete) allowdel=1; shift ;;
    --allow-revert) allowrev=1; shift ;;
    *) paths+=("$1"); shift ;;
  esac
done
# HAL cost-completeness: every kernel->HAL fn has a cost contract or exemption.
# Zero-cost HAL dispatch (AGENTS.md invariant 2): no `dyn Trait` in crates/hal
# outside the allowlist. Source-only check (seconds); the inlining half needs a
# release PDB (`scripts/check-zero-cost-hal.py --build`).
if [ -z "$sha" ] && [ -f scripts/check-zero-cost-hal.py ]; then python3 scripts/check-zero-cost-hal.py || { echo "safe-push: zero-cost HAL gate failed (scripts/check-zero-cost-hal.py)"; exit 1; }; fi
if [ -z "$sha" ] && [ -f scripts/check-hal-cost-complete.py ]; then python3 scripts/check-hal-cost-complete.py || { echo "safe-push: HAL cost-completeness gate failed (docs/hal-cost-manifest.txt)"; exit 1; }; fi
# Light source gates (seconds): hal shells, double-zero, frame mints, secret flow,
# pid reach, ring3, syscall-panic ratchet (blocking only for the pushed paths).
if [ -z "$sha" ] && [ -f scripts/light-gates.sh ]; then bash scripts/light-gates.sh "${paths[@]}" || { echo "safe-push: light gates failed (scripts/light-gates.sh)"; exit 1; }; fi
if [ -n "$sha" ]; then
  [ -z "$msg$since" ] && [ ${#paths[@]} -eq 0 ] || { echo "--sha takes no -m/--since/paths" >&2; exit 2; }
  cd "$(git rev-parse --show-toplevel)"
  c=$(git rev-parse --verify "$sha^{commit}")
  git fetch -q origin main
  base=$(git rev-parse origin/main)
  parents=$(git rev-list --parents -n1 "$c" | cut -d' ' -f2-)
  if [ "$parents" != "$base" ]; then
    echo "REFUSING: parent of $c is '$parents', origin/main is $base. Rebase and re-gate:"
    echo "  n=\$(git commit-tree \$(git merge-tree --write-tree $base $c) -p $base -m \"\$(git log -1 --format=%B $c)\") && scripts/guest-check.sh \$n && scripts/safe-push.sh --sha \$n"
    echo "  (if the rebuilt tree equals the gated one, its record still counts and guest-check is not needed)"
    exit 1
  fi
  tree=$(git rev-parse "$c^{tree}")
  [ -z "$wanttree" ] || [ "$tree" = "$(git rev-parse --verify "$wanttree^{tree}")" ] \
    || { echo "REFUSING: tree of $c is $tree, not the gated $wanttree"; exit 1; }
  echo "== diff --stat origin/main ($base) vs $c:"
  git diff --stat "$base" "$c"
  dels=$(git diff --numstat "$base" "$c" | awk '$2>200{print $3" (-"$2")"}')
  [ -z "$dels" ] || [ $allowdel = 1 ] || { echo "REFUSING: >200 deleted lines in: $dels (pass --allow-delete if intended)"; exit 1; }
  [ $allowrev = 1 ] || git show origin/main:scripts/stale-guard.py | python3 - "$base" "$c" || exit 1
  gate_ok "$c" || { echo "REFUSING: no guest gate for tree of $c. Run: scripts/guest-check.sh $c  (or cloud-qemu.sh --rev $c scripts/run-qemu.sh)"; exit 1; }
  ! ir_gate_needed "$base" "$c" || ir_gate_ok "$c" || { echo "REFUSING: $c touches interrupt-remapping paths; run: scripts/ir-gate.sh $c"; exit 1; }
  [ $dry = 1 ] && { echo "dry run, not pushed"; exit 0; }
  # Not a force push: a racing push makes this fail, never overwrites.
  git push -q origin "$c:refs/heads/main" && { echo "pushed $c"; exit 0; }
  echo "push rejected (origin moved?): rebase, re-gate, retry" >&2; exit 1
fi
[ -n "$msg" ] && [ -n "$since" ] && [ ${#paths[@]} -gt 0 ] || { echo "usage: $0 -m msg --since REV [--dry-run] path..." >&2; exit 2; }
since=$(git rev-parse --verify "$since^{commit}")
cd "$(git rev-parse --show-toplevel)"
for attempt in 1 2 3; do
  git fetch -q origin main
  base=$(git rev-parse origin/main)
  idx=$(mktemp); trap 'rm -f "$idx"' EXIT
  GIT_INDEX_FILE=$idx git read-tree "$base"
  tmpd=$(mktemp -d)
  for p in "${paths[@]}"; do
    if [ ! -e "$p" ]; then
      [ $allowdel = 1 ] || { echo "REFUSING: $p missing in worktree (stale tree?). Pass --allow-delete if intended."; exit 1; }
      GIT_INDEX_FILE=$idx git update-index --force-remove -- "$p"; continue; fi
    if git cat-file -e "$since:$p" 2>/dev/null && git cat-file -e "$base:$p" 2>/dev/null \
       && [ "$(git rev-parse "$since:$p")" != "$(git rev-parse "$base:$p")" ]; then
      # origin moved this file since you started: merge, don't overwrite.
      git show "$since:$p" > "$tmpd/base"; git show "$base:$p" > "$tmpd/theirs"; cp "$p" "$tmpd/ours"
      if ! git merge-file -q "$tmpd/ours" "$tmpd/base" "$tmpd/theirs"; then
        echo "REFUSING: $p conflicts with origin changes since $since. Merge by hand."; exit 1; fi
      blob=$(git hash-object -w "$tmpd/ours")
      mode=$(git ls-tree "$base" -- "$p" | awk '{print $1}')
      GIT_INDEX_FILE=$idx git update-index --add --cacheinfo "$mode,$blob,$p"
      echo "merged $p onto origin (changed since $since)"
    else
      GIT_INDEX_FILE=$idx git update-index --add -- "$p"
    fi
  done
  tree=$(GIT_INDEX_FILE=$idx git write-tree)
  changed=$(git diff --name-only "$base" "$tree")
  [ -n "$changed" ] || { echo "nothing to commit vs origin/main"; exit 0; }
  # Every changed path must be one the caller listed.
  bad=$(comm -23 <(echo "$changed" | sort) <(printf '%s\n' "${paths[@]}" | sort) || true)
  [ -z "$bad" ] || { echo "REFUSING: unexpected paths changed:"; echo "$bad"; exit 1; }
  echo "== diff --stat origin/main ($base) vs new tree:"
  git diff --stat "$base" "$tree"
  dels=$(git diff --numstat "$base" "$tree" | awk '$2>200{print $3" (-"$2")"}')
  [ -z "$dels" ] || [ $allowdel = 1 ] || { echo "REFUSING: >200 deleted lines in: $dels (pass --allow-delete if intended)"; exit 1; }
  [ $allowrev = 1 ] || git show origin/main:scripts/stale-guard.py | python3 - "$base" "$tree" || exit 1
  c=$(git commit-tree "$tree" -p "$base" -m "$msg")
  echo "commit $c"
  gate_ok "$c" || scripts/guest-check.sh "$c" || { echo "REFUSING: guest-check failed for $c"; exit 1; }
  ! ir_gate_needed "$base" "$c" || ir_gate_ok "$c" || scripts/ir-gate.sh "$c" || { echo "REFUSING: ir-gate failed for $c"; exit 1; }
  [ $dry = 1 ] && { echo "dry run, not pushed"; exit 0; }
  if git push -q origin "$c:refs/heads/main"; then echo "pushed $c"; exit 0; fi
  echo "push raced, retrying on new origin/main"
done
echo "push failed 3 times" >&2; exit 1
