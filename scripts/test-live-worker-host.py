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


def batch():
    # A valid worker may return independent requests in any order.
    return b''.join(json.dumps(dict(type='result', id=2**31 + 16 + i,
        output=f'    1\tbatch-{i}-end\n', title=None, metadata=None,
        images=[], error=None)).encode() + b'\n' for i in reversed(range(16)))


TIMEOUT = json.dumps(dict(type='hook_result', id=2147483683, outcome=dict(
    exit_code=124, stdout='', stderr='hook timed out after 1500ms', timed_out=True))).encode() + b'\n'
RELEASE = json.dumps(dict(type='hook_result', id=2147483681, outcome=dict(
    exit_code=0, stdout='cancel-followup-ok\n', stderr='', timed_out=False))).encode() + b'\n'


PEER = RELEASE.replace(b'2147483681', b'2147483682').replace(b'cancel-followup-ok', b'independent-peer-ok')
FOLLOW = TIMEOUT + RELEASE + PEER


def transcript(ids, output='    1\tframekernel-read-peer\n'):
    return b'RESTORED\n' + b''.join(json.dumps(dict(
        type='result', id=i, output=output, title=None, metadata=None,
        images=[], error=None)).encode() + b'\n' for i in ids)


class HostChallenge(unittest.TestCase):
    def test_restored_quota_after_replies(self):
        receipt = 'host verified 16 batch reads, cancel follow-up and overlapping peer\nhost verified restored tools: write edit read apply_patch agentgrep bash with stdio MCP and Python Git Node\nhost verified restored worker RPC ids: 2 3 4 5\n'
        rows = ['LIVE-RPC controller=120 id=1 ok', 'REBIND-REAP',
                'REBIND-SCM-STALE-REFUSED', 'REBIND-REFUSED-PIPES-INTACT',
                *(f'LIVE-RPC controller=120 id={i} ok' for i in range(2, 6)),
                'LIVE-TIMEOUT hook and child gone, peer alive',
                'LIVE-CANCEL hook and child gone, peer completed', '[memcg] memory.max reached: OOM kill (SIGKILL)',
                'RESTORED-LIMIT killed and reused 16 MiB', 'REBIND-PASS']
        check_logs(receipt, '\r\n'.join(rows))
        for invalid in ('2', '1', '05', '2147483648'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                check_logs(receipt.replace('4 5', '4 ' + invalid),
                           '\n'.join(rows).replace('id=5 ', f'id={invalid} '))
        for bad in (rows[:2] + rows[3:], rows[:-5] + rows[-4:],
                    rows[:-4] + rows[-5:], rows[:-5] + rows[-5:-3][::-1] + rows[-3:],
                    rows[:-4] + rows[-3:], rows[:-3] + rows[-1:], rows[:-3] + rows[-2:],
                    rows[:-2] + rows[-1:], rows[:-2] + rows[-3:],
                    rows[:-3] + rows[-2:-1] + rows[-3:-2] + rows[-1:]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check_logs(receipt, '\n'.join(bad))

    def test_failed_random_source(self):
        peer = Peer(b'RESTORED\n')
        with patch('secrets.randbelow', return_value=0), self.assertRaisesRegex(ValueError, 'distinct'):
            exchange(peer)
        self.assertFalse(hasattr(peer, 'sent'))

    def test_live(self):
        peer = Peer(transcript(range(2, 6)) + tools(2) + batch() + FOLLOW)
        with patch('secrets.randbelow', side_effect=[0, 0, 1, 2, 3]):
            exchange(peer)
        self.assertEqual(peer.sent, (2, 3, 4, 5))

    def test_post_thaw_tool_controls(self):
        valid = tools(2)
        for bad in [b'', tools(3), valid[:-1], valid + b'x',
                    valid.replace(b'"error": null', b'"error": "failed"', 1),
                    valid.replace(b'2147483648', b'2147483648.0', 1),
                    valid.replace(b'cli-roundtrip:EDITED-2', b'cli-roundtrip:EDITED-3'),
                    valid.replace(b'mcp-stdio-exchange-ok', b''),
                    b'edited-3'.join(valid.rsplit(b'edited-2', 1)),
                    valid.replace(b'edited-2:sealed-2', b'edited-2:stale'),
                    *[valid.replace(row, b'', 1) for row in valid.splitlines(True)]]:
            with patch('secrets.randbelow', side_effect=range(4)), self.assertRaises(ValueError):
                exchange(Peer(transcript(range(2, 6)) + bad + batch() + FOLLOW))

    def test_peer_can_reply_first(self):
        with patch('secrets.randbelow', side_effect=range(4)):
            exchange(Peer(transcript(range(2, 6)) + tools(2) + batch() + TIMEOUT + PEER + RELEASE))

    def test_timeout_controls(self):
        prefix = transcript(range(2, 6)) + tools(2) + batch()
        for bad in (b'', TIMEOUT * 2, TIMEOUT[:-1],
                    TIMEOUT.replace(b'hook_result', b'result'),
                    TIMEOUT.replace(b'2147483683', b'2147483680'),
                    TIMEOUT.replace(b'2147483683', b'2147483683.0'),
                    TIMEOUT.replace(b': 124', b': 0'),
                    TIMEOUT.replace(b': 124', b': 124.0'),
                    TIMEOUT.replace(b'true', b'false'), TIMEOUT.replace(b'true', b'1'),
                    TIMEOUT.replace(b'"stdout": ""', b'"stdout": "unexpected"'),
                    TIMEOUT.replace(b'"stderr": "hook timed out after 1500ms"', b'"stderr": "unexpected"')):
            with self.subTest(bad=bad), patch('secrets.randbelow', side_effect=range(4)), self.assertRaises(ValueError):
                exchange(Peer(prefix + bad + RELEASE + PEER))
        for late in (PEER + TIMEOUT + RELEASE, RELEASE + TIMEOUT + PEER, RELEASE + PEER + TIMEOUT):
            with self.subTest(late=late), patch('secrets.randbelow', side_effect=range(4)), self.assertRaises(ValueError):
                exchange(Peer(prefix + late))

    def test_batch_and_cancel_controls(self):
        valid = batch() + FOLLOW
        hooks = batch() + TIMEOUT
        for bad in (hooks, hooks + PEER, hooks + RELEASE, hooks + PEER * 2,
                    hooks + RELEASE * 2, valid.replace(b'independent-peer-ok', b'wrong'),
                    valid + FOLLOW, valid.replace(b'batch-0-end', b'batch-1-end'),
                    valid.replace(b'2147483664', b'2147483665'),
                    valid.replace(b'2147483681', b'2147483680'),
                    valid.replace(b'"exit_code": 0', b'"exit_code": false'),
                    valid.replace(b'"timed_out": false', b'"timed_out": true'),
                    valid.replace(b'cancel-followup-ok', b'wrong'),
                    *[valid.replace(row, b'', 1) for row in batch().splitlines(True)]):
            with patch('secrets.randbelow', side_effect=range(4)), self.assertRaises(ValueError):
                exchange(Peer(transcript(range(2, 6)) + tools(2) + bad))

    def test_ambiguous_response_rejected(self):
        for field in (b'"id": 2.0', b'"id": 99, "id": 2'):
            data = transcript(range(2, 6)).replace(b'"id": 2', field, 1)
            with self.subTest(field=field), patch('secrets.randbelow', side_effect=range(4)), self.assertRaises(ValueError):
                exchange(Peer(data + tools(2) + batch() + FOLLOW))

    def test_replay_rejected(self):
        with patch('secrets.randbelow', side_effect=range(4, 8)), self.assertRaises(ValueError):
            exchange(Peer(transcript(range(2, 6)) + tools(6) + batch() + FOLLOW))

    def test_missing_wrong_or_overlong(self):
        for data in (transcript([2]), transcript([2, 4, 3, 5]), transcript(range(2, 6), 'echo'),
                     b'RESTORED\n' + b' ' * 513 + b'\n', b'REBIND-REAP\n'):
            with self.subTest(data=data), patch('secrets.randbelow', side_effect=range(4)), self.assertRaises(ValueError):
                exchange(Peer(data + tools(2) + batch() + FOLLOW))


if __name__ == '__main__':
    unittest.main()
