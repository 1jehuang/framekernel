"""Process-crash and failure-boundary tests for the trusted local store."""
import multiprocessing
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import xboot_store as store


def die_at(root, old, boundary):
    def checkpoint(point):
        if point == boundary:
            os._exit(81)
    store.publish(root, 'ws', b'new', old, checkpoint)


class Publication(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / 'store'
        self.old = store.publish(self.root, 'ws', b'old')

    def crash(self, point, visible):
        p = multiprocessing.Process(target=die_at, args=(self.root, self.old, point))
        p.start()
        p.join(10)
        self.assertEqual(p.exitcode, 81)
        self.assertEqual(store.read(self.root, 'ws'), visible)
        new = store.publish(self.root, 'ws', b'new', self.old)
        self.assertEqual(store.read(self.root, 'ws'), b'new')
        self.assertEqual(store.verified(self.root, self.old), b'old')
        self.assertEqual(store.publish(self.root, 'ws', b'new', self.old), new)
        with self.assertRaisesRegex(ValueError, 'changed'):
            store.publish(self.root, 'ws', b'stale', self.old)

    def test_before_replace(self):
        self.crash('before-replace', b'old')

    def test_after_replace(self):
        self.crash('after-replace', b'new')

    def test_fsync_failures(self):
        sync = store.syncdir
        for directory, visible in [('objects', b'old'), ('heads', b'new')]:
            def fail(path):
                if path == self.root / directory:
                    raise OSError('durability unknown')
                sync(path)
            with patch.object(store, 'syncdir', fail), self.assertRaises(OSError):
                store.publish(self.root, 'ws', b'new', self.old)
            self.assertEqual(store.read(self.root, 'ws'), visible)
        store.publish(self.root, 'ws', b'new', self.old)

    def test_damage_fails_closed(self):
        (self.root / 'objects' / self.old).write_bytes(b'corrupt')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            store.read(self.root, 'ws')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            store.publish(self.root, 'ws', b'old')
        (self.root / 'heads/ws').write_text('../wrong')
        with self.assertRaisesRegex(ValueError, 'malformed'):
            store.read(self.root, 'ws')


if __name__ == '__main__':
    unittest.main()
