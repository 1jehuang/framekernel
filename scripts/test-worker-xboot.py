import runpy
import subprocess
import sys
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
        self.receiver = 'XBOOT-IMPORT handle=1 errno=0\nLIVE-FREEZE controller=4 snapshot=0\nLIVE-RPC controller=4 id=2 ok\nLIVE-RESTORED worker=3 original=3\nWORKER-XBOOT-PASS'
        self.write('receiver', self.receiver)
        self.refused = 'XBOOT-IMPORT handle=-1 errno=22\nWORKER-XBOOT-REJECTED'
        for tag in ('wrongkey', 'runtime', 'peer', 'stale_base'):
            self.write(tag, self.refused)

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

    def test_serial_framing_preserves_record_contents(self):
        path = self.run_dir / 'receiver.log'
        serial = path.read_bytes().replace(b'\n', b'\r\n')
        path.write_bytes(serial)
        self.assertTrue(accepted(self.run_dir))
        path.write_bytes(serial.replace(b'id=2 ok\r', b'id=2 ok\t\r'))
        self.assertFalse(accepted(self.run_dir))

    def test_cli_cannot_downgrade_scale_with_invalid_arguments(self):
        cmd = [sys.executable, Path(__file__).with_name('check-worker-xboot.py'), self.run_dir]
        for args, rc in [((), 0), (('0',), 0), (('1',), 1), (('01',), 2),
                         (('true',), 2), (('1', 'extra'), 2)]:
            with self.subTest(args=args):
                self.assertEqual(subprocess.run(cmd + list(args), capture_output=True).returncode, rc)

    def test_cli_reports_unreadable_refusal_control(self):
        path = self.run_dir / 'peer.log'
        path.unlink()
        cmd = [sys.executable, Path(__file__).with_name('check-worker-xboot.py'), self.run_dir]
        for data in (None, b'XBOOT-IMPORT \xff\n'):
            if data is not None:
                path.write_bytes(data)
            result = subprocess.run(cmd, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b'unreadable worker cross-boot evidence', result.stderr)
            self.assertNotIn(b'Traceback', result.stderr)
            self.assertEqual(result.stdout, b'')

    def test_scale_requires_verified_bytes_response_and_bounded_time(self):
        receipt = 'WORKER-XBOOT-BYTES preseeded=1072693248 snapshot=1048576\n'
        log = 'WORKER-XBOOT-READY\n' + self.receiver.replace('LIVE-RPC', receipt + 'LIVE-RPC')
        self.write('receiver', log)
        for tag in ('wrongkey', 'runtime', 'peer', 'stale_base'):
            self.write(tag, 'WORKER-XBOOT-READY\n' + self.refused)
        timing = self.run_dir / 'elapsed_ns'
        timing.write_text('120000000000\n')
        self.assertFalse(accepted(self.run_dir, True))
        (self.run_dir / 'base_fetch_ns').write_text('100\n')
        (self.run_dir / 'staging_ns').write_text('99\n')
        self.assertFalse(accepted(self.run_dir, True))
        (self.run_dir / 'staging_ns').write_text('101\n')
        self.assertTrue(accepted(self.run_dir, True))
        timing.write_text('120000000001\n')
        self.assertFalse(accepted(self.run_dir, True))
        timing.write_text('123\n')
        self.write('receiver', log.replace(receipt, ''))
        self.assertFalse(accepted(self.run_dir, True))

    def test_refusal(self):
        for tag in ('wrongkey', 'runtime', 'peer', 'stale_base'):
            self.write(tag, 'WORKER-XBOOT-PASS')
            self.assertFalse(accepted(self.run_dir))
            for bad in ('WORKER-XBOOT-REJECTED', self.refused.replace('-1 errno=22', '1 errno=0'),
                        self.refused.replace('errno=22', 'errno=12')):
                self.write(tag, bad)
                self.assertFalse(accepted(self.run_dir))
            self.write(tag, self.refused)

    def test_peer_control_cannot_alias_wrong_key_log(self):
        peer = self.run_dir / 'peer.log'
        wrongkey = self.run_dir / 'wrongkey.log'
        for link in (peer.hardlink_to, peer.symlink_to):
            peer.unlink()
            link(wrongkey)
            self.assertFalse(accepted(self.run_dir))

    def test_owner_import_must_be_unique_and_successful(self):
        result, rest = self.receiver.split('\n', 1)
        for bad in (rest, result + '\n' + self.receiver, self.receiver.replace('handle=1', 'handle=0'),
                    self.receiver.replace('errno=0', 'errno=22'), rest + '\n' + result):
            self.write('receiver', bad)
            self.assertFalse(accepted(self.run_dir))

    def test_workspace_checks_every_byte_and_eof(self):
        fixture = self.run_dir / 'fixture'
        src = '#include "worker_xboot_workspace.h"\n' + '''
int main(int argc, char **argv) {
    return argc != 3 || workspace_part(argv[1], 1023, argv[2][0] == 'w');
}
'''
        include = Path(__file__).resolve().parents[1] / 'crates/usertest'
        subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', '-I', str(include),
                        '-xc', '-', '-o', fixture], input=src, text=True, check=True)
        cmd = [fixture, self.run_dir]
        subprocess.run(cmd + ['w'], check=True)
        subprocess.run(cmd + ['r'], check=True)
        file = self.run_dir / 'part-1023'
        data = file.read_bytes()
        for corrupt in (data[:-1], data + b'x', bytes(len(data)),
                        data[4096:] + data[:4096],
                        data[:517239] + bytes([data[517239] ^ 1]) + data[517240:]):
            file.write_bytes(corrupt)
            self.assertNotEqual(subprocess.run(cmd + ['r']).returncode, 0)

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
