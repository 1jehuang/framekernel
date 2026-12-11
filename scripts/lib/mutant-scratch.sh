# Shared helper for mutant scripts: source it, then call `mutant_scratch_enter`.
# Extracts `git archive ${MUTANT_REV:-HEAD}` of the repo into a private scratch
# dir (removed on EXIT) and cd's into it, so every in-place mutation and
# cp-restore below happens on the scratch copy, never the shared working tree.
# Sets MUTANT_ROOT (shared repo, read-only) and MUTANT_SCRATCH.
mutant_scratch_enter() {
  MUTANT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)" || exit 2
  MUTANT_SCRATCH="$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/rk-mutants.XXXXXX")" || exit 2
  trap 'rm -rf "$MUTANT_SCRATCH"' EXIT
  if git -C "$MUTANT_ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    git -C "$MUTANT_ROOT" archive "${MUTANT_REV:-HEAD}" | tar -x -C "$MUTANT_SCRATCH" || exit 2
    echo "mutants: scratch of $(git -C "$MUTANT_ROOT" rev-parse --short "${MUTANT_REV:-HEAD}") at $MUTANT_SCRATCH"
  else # exported tree (e.g. cloud-qemu box): copy it, minus build output
    tar -C "$MUTANT_ROOT" --exclude=./target --exclude=./.git -cf - . | tar -x -C "$MUTANT_SCRATCH" || exit 2
    echo "mutants: scratch copy of $MUTANT_ROOT (no git) at $MUTANT_SCRATCH"
  fi
  cd "$MUTANT_SCRATCH" || exit 2
}
