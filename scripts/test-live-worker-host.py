"""A previous run's complete valid responses must not pass a fresh challenge."""
import io
import json
import runpy
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

host = runpy.run_path(str(Path(__file__).with_name('live-worker-host.py')))
exchange = host['exchange']
check_logs = host['check_logs']


class Peer(io.BytesIO):
    def write(self, data):
        self.sent = struct.unpack('!4I', data)
        return len(data)


def tools(nonce):
    return b''.join(json.dumps(row).encode() + b'\n' for row in
                    json.loads(host['TOOLS'].replace('@NONCE@', str(nonce))))


def transcript(ids, output='    1\tframekernel-read-peer\n'):
    return b'RESTORED\n' + b''.join(json.dumps(dict(
        type='result', id=i, output=output, title=None, metadata=None,
        images=[], error=None)).encode() + b'\n' for i in ids)


class HostChallenge(unittest.TestCase):
    def test_restored_quota_after_replies(self):
        receipt = 'host verified restored tools: write edit read apply_patch agentgrep bash\nhost verified restored worker RPC ids: 2 3 4 5\n'
        rows = ['LIVE-RPC controller=120 id=1 ok', 'REBIND-REAP',
                'REBIND-REFUSED-PIPES-INTACT',
                *(f'LIVE-RPC controller=120 id={i} ok' for i in range(2, 6)),
                '[memcg] memory.max reached: OOM kill (SIGKILL)',
                'RESTORED-LIMIT killed and reused 16 MiB', 'REBIND-PASS']
        check_logs(receipt, '\r\n'.join(rows))
        for bad in (rows[:-3] + rows[-1:], rows[:-3] + rows[-2:],
                    rows[:-2] + rows[-1:], rows[:-2] + rows[-3:],
                    rows[:-3] + rows[-2:-1] + rows[-3:-2] + rows[-1:]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check_logs(receipt, '\n'.join(bad))

    def test_live(self):
        peer = Peer(transcript(range(2, 6)) + tools(2))
        with patch('secrets.randbelow', side_effect=range(4)):
            exchange(peer)
        self.assertEqual(peer.sent, (2, 3, 4, 5))

    def test_post_thaw_tool_controls(self):
        valid = tools(2)
        for bad in [b'', tools(3), valid[:-1], valid + b'x',
                    valid.replace(b'"error": null', b'"error": "failed"', 1),
                    valid.replace(b'2147483648', b'2147483648.0', 1),
                    valid.replace(b'edited-2:sealed-2', b'edited-2:stale'),
                    *[valid.replace(row, b'', 1) for row in valid.splitlines(True)]]:
            with patch('secrets.randbelow', side_effect=range(4)), self.assertRaises(ValueError):
                exchange(Peer(transcript(range(2, 6)) + bad))

    def test_ambiguous_response_rejected(self):
        for field in (b'"id": 2.0', b'"id": 99, "id": 2'):
            data = transcript(range(2, 6)).replace(b'"id": 2', field, 1)
            with self.subTest(field=field), patch('secrets.randbelow', side_effect=range(4)), self.assertRaises(ValueError):
                exchange(Peer(data))

    def test_replay_rejected(self):
        with patch('secrets.randbelow', side_effect=range(4, 8)), self.assertRaises(ValueError):
            exchange(Peer(transcript(range(2, 6))))

    def test_missing_wrong_or_overlong(self):
        for data in (transcript([2]), transcript([2, 4, 3, 5]), transcript(range(2, 6), 'echo'),
                     b'RESTORED\n' + b' ' * 513 + b'\n', b'REBIND-REAP\n'):
            with self.subTest(data=data), patch('secrets.randbelow', side_effect=range(4)), self.assertRaises(ValueError):
                exchange(Peer(data))


if __name__ == '__main__':
    unittest.main()
