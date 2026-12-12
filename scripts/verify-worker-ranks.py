#!/usr/bin/env python3
"""Match the four worker checkers' rank arithmetic to Lean, not their data sources."""
import ast
from pathlib import Path
import shutil
import subprocess

SCRIPTS = Path(__file__).resolve().parent
LEAN = SCRIPTS.parent / 'proofs/lean'
MODEL = LEAN / 'RkProofs/WorkerRanks.lean'
FORMULA = '(p * n + 99) / 100 - 1'


def check_formula(source, level, count):
    tree = ast.parse(source)
    fn, = [f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name == 'check']
    # Pin the sole floor division and its enclosing subtraction together.
    div, = [e for e in ast.walk(fn) if isinstance(e, ast.BinOp) and isinstance(e.op, ast.FloorDiv)]
    expr, = [e for e in ast.walk(fn) if isinstance(e, ast.BinOp) and e.left is div]
    expected = FORMULA.replace(' / ', ' // ').replace('n', count).replace('p *', level + ' *')
    if ast.dump(expr) != ast.dump(ast.parse(expected, mode='eval').body):
        raise ValueError('rank arithmetic drift')


def main():
    model = MODEL.read_text()
    if model.count('def index (p n : Nat) : Nat := ' + FORMULA + '\n') != 1:
        raise ValueError('review nearest-rank projection')
    for name, level, count in [('boot', 'p', 'planned'), ('cancel', '99', 'planned'),
                               ('snapshot-latency', '99', 'planned'), ('rtt', 'percentile', 'n')]:
        source = (SCRIPTS / f'check-worker-{name}.py').read_text()
        check_formula(source, level, count)
        try:
            check_formula(source.replace('+ 99)', '+ 98)'), level, count)
        except ValueError:
            pass
        else:
            raise ValueError(f'{name} rounding mutant survived')
        subprocess.run(['python3', str(SCRIPTS / f'test-worker-{name}.py')], check=True)
    lean = shutil.which('lean') or str(Path.home() / '.elan/bin/lean')
    subprocess.run([lean, '-DwarningAsError=true', str(MODEL)], cwd=LEAN, check=True)
    for mutant in ('+ 98)', '+ 100)'):
        run = subprocess.run([lean, '--stdin'], cwd=LEAN, text=True, capture_output=True,
                             input=model.replace('+ 99)', mutant))
        if run.returncode != 1 or 'omega could not prove' not in run.stdout:
            raise ValueError(f'unexpected Lean mutation result: {run.stdout} {run.stderr}')
    print('Worker rank projections, checker tests and Lean rounding controls passed')


if __name__ == '__main__':
    main()
