"""Validate the ordered Kani result records of one ENA proof invocation."""
from pathlib import Path
import sys

harness = 'ena::proofs::prove_ena_stale_probe_verdict'
expected = [f'Checking harness {harness}...']
if sys.argv[1] == 'baseline':
    expected += ['VERIFICATION:- SUCCESSFUL',
                 'Complete - 1 successfully verified harnesses, 0 failures, 1 total.']
elif sys.argv[1] == 'control':
    expected += ['Failed Checks: assertion failed: result == (admitted && refused && faults != 0).then_some(faults)',
                 'VERIFICATION:- FAILED', f'Verification failed for - {harness}',
                 'Complete - 0 successfully verified harnesses, 1 failures, 1 total.']
else:
    sys.exit('expected baseline or control')
prefixes = ('Checking harness ', 'VERIFICATION:', 'Complete -', 'Failed Checks:', 'Verification failed for')
with Path(sys.argv[2]).open() as log:
    if [line for line in log if line.startswith(prefixes)] != [s + '\n' for s in expected]:
        sys.exit('FAIL: incomplete, contradictory or unexpected ENA proof record')
