"""Run the complete justrust modelcheck build locally with the gate's environment."""
import os
from pathlib import Path
import re
import subprocess
import sys


def main(log):
    budget = os.environ.get('MODELCHECK_ITERS', '')
    if not re.fullmatch(r'[1-9][0-9]{0,19}', budget) or int(budget) > 2 * sys.maxsize + 1:
        sys.exit('invalid MODELCHECK_ITERS')
    deps = Path.cwd() / 'target/release/deps'
    expected = {p.stem for p in Path('crates/modelcheck/tests').glob('*.rs')}
    if not expected:
        sys.exit('no modelcheck integration tests found')
    expected.add('modelcheck')
    binaries = {}
    prefix = 'justrust test executable: '
    for line in Path(log).read_text().splitlines():
        if not line.startswith(prefix):
            continue
        path = Path(line[len(prefix):])
        match = re.fullmatch(r'(\w+)-[0-9a-f]{16}', path.name)
        if (not match or match[1] not in expected or match[1] in binaries
                or path.parent != deps or path.resolve() != path
                or not path.is_file() or not os.access(path, os.X_OK)):
            sys.exit(f'unexpected, duplicate or invalid modelcheck executable: {path}')
        binaries[match[1]] = path
    if expected != binaries.keys():
        sys.exit(f'missing modelcheck binaries: {sorted(expected - binaries.keys())}')
    for name, path in sorted(binaries.items()):
        print(f'modelcheck: {name} MODELCHECK_ITERS={budget}', flush=True)
        run = subprocess.run([path, '--test-threads=1'], stdout=subprocess.PIPE, text=True)
        print(run.stdout, end='', flush=True)
        results = [s for s in run.stdout.splitlines() if s.startswith('test result:')]
        if (run.returncode or len(results) != 1 or not re.fullmatch(
                r'test result: ok\. [1-9]\d* passed; 0 failed; 0 ignored; 0 measured; '
                r'0 filtered out; finished in [0-9.]+s', results[0])):
            sys.exit(f'modelcheck failed or incomplete: {name}')


if __name__ == '__main__':
    main(sys.argv[1])
