import runpy
import tempfile
import unittest
from pathlib import Path

accepted = runpy.run_path(str(Path(__file__).with_name('check-worker-xboot.py')))['accepted']


class WorkerBoot(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.run_dir = Path(tmp.name)
        self.producer = ('LIVE-RPC controller=2 id=1 ok\nLIVE-FREEZE controller=2 snapshot=1\n'
                         'LIVE-REAP original=3\nXBOOT-LOCAL-IMPORT handle=2 errno=0')
        self.write('producer', self.producer)
        self.receiver = 'LIVE-FREEZE controller=4 snapshot=0\nLIVE-RPC controller=4 id=2 ok\nLIVE-RESTORED worker=3 original=3\nWORKER-XBOOT-PASS'
        self.write('receiver', self.receiver)
        for tag in ('wrongkey', 'runtime', 'peer', 'stale_base'):
            self.write(tag, 'WORKER-XBOOT-REJECTED')

    def write(self, tag, text):
        (self.run_dir / (tag + '.log')).write_text(text + '\n')

    def test_continuation(self):
        self.assertTrue(accepted(self.run_dir))
        for bad in ('LIVE-RPC controller=4 id=1 ok\n' + self.receiver,
                    self.receiver.replace('id=2', 'id=1'),
                    self.receiver.replace('worker=3', 'worker=5'),
                    self.receiver.replace('snapshot=0', 'snapshot=2')):
            self.write('receiver', bad)
            self.assertFalse(accepted(self.run_dir))

    def test_refusal(self):
        for tag in ('wrongkey', 'runtime', 'peer', 'stale_base'):
            self.write(tag, 'WORKER-XBOOT-PASS')
            self.assertFalse(accepted(self.run_dir))
            self.write(tag, 'WORKER-XBOOT-REJECTED')

    def test_local_import_required(self):
        self.write('producer', self.producer.rsplit('\n', 1)[0])
        self.assertFalse(accepted(self.run_dir))

    def test_import_without_execution_is_not_recovery(self):
        for receipt in ('handle=-1 errno=22', 'handle=2 errno=0'):
            with self.subTest(receipt=receipt):
                self.write('receiver', f'PORTABLE-IMPORT {receipt}\nWORKER-XBOOT-PASS')
                self.assertFalse(accepted(self.run_dir))


if __name__ == '__main__':
    unittest.main()
