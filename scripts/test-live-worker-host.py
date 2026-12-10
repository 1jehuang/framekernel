"""A previous run's complete valid responses must not pass a fresh challenge."""
import io
import json
import runpy
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

exchange = runpy.run_path(str(Path(__file__).with_name('live-worker-host.py')))['exchange']


class Peer(io.BytesIO):
    def write(self, data):
        self.sent = struct.unpack('!4I', data)
        return len(data)


def transcript(ids, output='    1\tframekernel-read-peer\n'):
    return b'RESTORED\n' + b''.join(json.dumps(dict(
        type='result', id=i, output=output, title=None, metadata=None,
        images=[], error=None)).encode() + b'\n' for i in ids)


class HostChallenge(unittest.TestCase):
    def test_live(self):
        peer = Peer(transcript(range(2, 6)))
        with patch('secrets.randbelow', side_effect=range(4)):
            exchange(peer)
        self.assertEqual(peer.sent, (2, 3, 4, 5))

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
