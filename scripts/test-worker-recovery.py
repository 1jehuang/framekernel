"""Synthetic recovery evidence, not a physical host-loss test."""
import subprocess
import sys
import unittest
from pathlib import Path

CHECKER = Path(__file__).with_name('check-worker-recovery.py')
HEADER = ('sample,source_host,replacement_host,tenant,restored_tenant,ack_commit,restored_commit,'
          'fixture_bytes,committed_sha256,restored_sha256,missing_acks,cross_tenant_restores,'
          'host_loss_ns,replacement_ready_ns,read_result_ns,status')


def sample(i=0, **changes):
    fields = dict(zip(HEADER.split(','), [i, 'metal-a', 'metal-b', 'alice', 'alice', f'c{i+1}', f'c{i+1}',
                                         1073741824, 'a' * 64, 'a' * 64, 0, 0, 1, 200_000_000_000,
                                         320_000_000_000, 'matched']))
    fields.update(changes)
    return ','.join(map(str, fields.values()))


def run(rows, planned=1, header=HEADER):
    return subprocess.run([sys.executable, CHECKER, '-', '--planned', str(planned)],
                          input='\n'.join([header, *rows]) + '\n', text=True, capture_output=True)


class Recovery(unittest.TestCase):
    def invalid(self, *args, **kwargs):
        result = run(*args, **kwargs)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('invalid recovery evidence:', result.stderr)
        self.assertEqual(result.stdout, '')

    def test_exact_deadline_excludes_provisioning(self):
        result = run([sample(1), sample(read_result_ns=200_000_000_001)], 2)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('max_ready_to_read_ns=120000000000 ', result.stdout)

    def test_one_late_read_fails_even_above_p99(self):
        rows = [sample(i) for i in range(100)]
        rows[3] = sample(3, read_result_ns=320_000_000_001)
        result = run(rows, 100)
        self.assertEqual(result.returncode, 1)
        self.assertIn('max_ready_to_read_ns=120000000001 ', result.stdout)

    def test_relabelled_receipt_cannot_replace_a_missing_commit(self):
        self.invalid([sample(), sample(1, ack_commit='c1', restored_commit='c1')], 2)
        other = sample(1, tenant='bob', restored_tenant='bob', ack_commit='c1', restored_commit='c1')
        result = run([sample(), other], 2)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_plan_and_format(self):
        self.invalid([], 0)
        self.invalid([sample()], 2)
        self.invalid([sample(), sample()], 2)
        self.invalid([sample(1)])
        self.invalid([sample()], header='sample')
        self.invalid([sample() + ',extra'])
        self.invalid(['"unterminated'])

    def test_failed_evidence(self):
        for change in [dict(source_host='metal-b'), dict(source_host=''), dict(replacement_host='METAL-A'),
                       dict(tenant='', restored_tenant=''), dict(restored_tenant='bob'),
                       dict(ack_commit='', restored_commit=''), dict(restored_commit='c0'),
                       dict(missing_acks=1), dict(cross_tenant_restores=1), dict(fixture_bytes=10**9),
                       dict(restored_sha256='b' * 64), dict(committed_sha256='x', restored_sha256='x'),
                       dict(host_loss_ns=-1), dict(replacement_ready_ns=0), dict(read_result_ns=''),
                       dict(read_result_ns=200_000_000_000), dict(status='timeout'), dict(status='error')]:
            with self.subTest(change=change):
                self.invalid([sample(), sample(1, **change)], 2)


if __name__ == '__main__':
    unittest.main()
