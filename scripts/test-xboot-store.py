"""Process-crash and failure-boundary tests for the trusted local store."""
import fcntl
import hashlib
import io
import multiprocessing
import os
import runpy
import sys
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


def die_during_restore(root, digest, dest):
    def interrupted_copy(source, staged):
        chunk = source.read(store.CHUNK_SIZE)
        if len(chunk) != store.CHUNK_SIZE or staged.write(chunk) != len(chunk):
            raise AssertionError('first restore chunk not staged')
        staged.flush()
        os._exit(82)
    with patch.object(store, 'stream_digest', interrupted_copy):
        store.restore_digest(root, digest, dest)


def pause_publication(root, old, entered, release):
    def checkpoint(point):
        if point == 'before-replace':
            entered.set()
            if not release.wait(15):
                raise TimeoutError('test never released pending head')
    store.publish(root, 'ws', b'shared', old, checkpoint)


def compete(root, old, payload, gate):
    gate.wait(timeout=10)
    try:
        store.publish(root, 'ws', payload, old)
    except ValueError as error:
        if str(error) != 'workspace head changed':
            raise
        raise SystemExit(17)


class Publication(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / 'store'
        self.old = store.publish(self.root, 'ws', b'old')

    def test_shared_object_survives_independent_head_rollback(self):
        peer = store.publish(self.root, 'peer', b'old')
        self.assertEqual(peer, self.old)
        left = store.publish(self.root, 'ws', b'left', self.old)
        self.assertEqual(store.read(self.root, 'peer'), b'old')
        store.publish(self.root, 'peer', b'right', peer)
        self.assertEqual(store.publish(self.root, 'ws', b'old', left), self.old)
        self.assertEqual(store.read(self.root, 'ws'), b'old')
        self.assertEqual(store.read(self.root, 'peer'), b'right')
        self.assertEqual(store.verified(self.root, left), b'left')

    def test_delayed_expected_head_can_publish_after_aba(self):
        store.publish(self.root, 'peer', b'old')
        expected = store.current(store.headpath(self.root, 'ws'))
        middle = store.publish(self.root, 'ws', b'middle', expected)
        with self.assertRaisesRegex(ValueError, '^workspace head changed$'):
            store.publish(self.root, 'ws', b'delayed', expected)
        self.assertEqual(store.publish(self.root, 'ws', b'old', middle), expected)

        # The local precondition compares content digests, not generations.
        store.publish(self.root, 'ws', b'delayed', expected)
        self.assertEqual(store.read(self.root, 'ws'), b'delayed')
        self.assertEqual(store.read(self.root, 'peer'), b'old')

    def test_would_block_is_not_snapshot_eof(self):
        objects = self.root / 'objects'
        before = set(objects.iterdir())
        rfd, wfd = os.pipe()
        with os.fdopen(rfd, 'rb', buffering=0) as source, os.fdopen(wfd, 'wb', buffering=0) as writer:
            os.set_blocking(source.fileno(), False)
            writer.write(b'prefix')
            # The writer is still open: the empty pipe after the prefix is not EOF.
            with self.assertRaises(BlockingIOError):
                store.publish_stream(self.root, 'ws', source, self.old)
        self.assertEqual(set(objects.iterdir()), before)
        self.assertEqual(store.read(self.root, 'ws'), b'old')
        rfd, wfd = os.pipe()
        with os.fdopen(rfd, 'rb', buffering=0) as source:
            os.set_blocking(source.fileno(), False)
            with os.fdopen(wfd, 'wb', buffering=0) as writer:
                writer.write(b'prefixsuffix')
            # The replacement writer is closed: after its bytes, EOF is real.
            store.publish_stream(self.root, 'ws', source, self.old)
        self.assertEqual(store.read(self.root, 'ws'), b'prefixsuffix')

    def test_head_parser_reads_only_fixed_record_and_trailing_byte(self):
        head = self.root / 'heads/ws'
        record = (self.old + '\n').encode('ascii')
        for raw in (record[:-1], record, record + b'x', record + b'\n' * 5000):
            head.write_bytes(raw)
            with head.open('rb') as stream, patch.object(Path, 'open', return_value=stream), \
                    patch.object(stream, 'read', wraps=stream.read) as read:
                if raw == record:
                    self.assertEqual(store.current(head), self.old)
                else:
                    with self.assertRaisesRegex(ValueError, 'malformed'):
                        store.current(head)
                read.assert_called_once_with(66)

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

    def test_pinned_base_restoration_never_falls_back_to_head(self):
        new = store.publish(self.root, 'ws', b'new', self.old)
        replacement = self.root.parent / 'replacement'
        replacement.mkdir()
        archive = replacement / 'base.tar'
        store.restore_digest(self.root, self.old, archive)
        self.assertEqual(archive.read_bytes(), b'old')
        archive.unlink()
        obj = self.root / 'objects' / self.old
        obj.write_bytes(b'bad')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            store.restore_digest(self.root, self.old, archive)
        self.assertEqual(list(replacement.iterdir()), [])
        obj.unlink()
        with self.assertRaises(FileNotFoundError):
            store.restore_digest(self.root, self.old, archive)
        with self.assertRaisesRegex(ValueError, 'invalid expected digest'):
            store.restore_digest(self.root, '../heads/ws', archive)
        self.assertEqual(list(replacement.iterdir()), [])
        self.assertEqual(store.current(self.root / 'heads/ws'), new)

    def test_missing_head_requires_initial_publication(self):
        head = store.headpath(self.root, 'fresh')
        with self.assertRaisesRegex(ValueError, 'workspace head changed'):
            store.publish(self.root, 'fresh', b'first', self.old)
        self.assertFalse(head.exists())
        digest = store.publish(self.root, 'fresh', b'first')
        self.assertEqual(store.publish(self.root, 'fresh', b'first'), digest)
        with self.assertRaisesRegex(ValueError, 'workspace head changed'):
            store.publish(self.root, 'fresh', b'second')
        self.assertEqual(store.current(head), digest)

    def test_invalid_expected_head_is_not_a_successful_retry(self):
        for expected in ('', '../heads/ws', self.old.upper(), self.old + '\n'):
            with self.assertRaisesRegex(ValueError, 'invalid expected head digest'):
                store.publish(self.root, 'ws', b'old', expected)
        self.assertEqual(store.read(self.root, 'ws'), b'old')

    def test_read_cli_does_not_ignore_expected_head(self):
        import subprocess
        successor = store.publish(self.root, 'ws', b'new', self.old)
        out = self.root.parent / 'receiver'
        out.write_bytes(b'untouched')
        for action, key in [('read', 'ws'), ('read-digest', successor)]:
            for flag in ('--expected', '--expected-head'):
                with self.subTest(action=action, flag=flag):
                    proc = subprocess.run([sys.executable, store.__file__, action, self.root,
                                           key, out, flag, self.old], capture_output=True)
                    self.assertEqual(proc.returncode, 2)
                    self.assertIn(b'use read-digest', proc.stderr)
                    self.assertEqual(out.read_bytes(), b'untouched')

    def test_restore_keeps_selected_revision_when_head_advances(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event

        ready, release = Event(), Event()
        dest = self.root.parent / 'receiver'
        dest.write_bytes(b'prior receiver contents')
        original_replace = os.replace

        def pause_receiver(src, dst):
            if dst == dest:
                ready.set()
                if not release.wait(10):
                    raise TimeoutError('receiver was not released')
            return original_replace(src, dst)

        with ThreadPoolExecutor(1) as pool, patch.object(os, 'replace', pause_receiver):
            restoring = pool.submit(store.restore_file, self.root, 'ws', dest)
            try:
                self.assertTrue(ready.wait(5))
                store.publish(self.root, 'ws', b'new', self.old)
                self.assertEqual(store.read(self.root, 'ws'), b'new')
                self.assertEqual(dest.read_bytes(), b'prior receiver contents')
            finally:
                release.set()
            restoring.result(timeout=5)
        self.assertEqual(dest.read_bytes(), b'old')
        store.restore_file(self.root, 'ws', dest)
        self.assertEqual(dest.read_bytes(), b'new')

    def test_short_second_chunk_never_publishes_or_restores_partial_bytes(self):
        payload = b'x' * store.CHUNK_SIZE + b'tail'
        objects = self.root / 'objects'
        dest = self.root.parent / 'receiver.img'
        dest.write_bytes(b'previous receiver')
        make_temp = tempfile.NamedTemporaryFile

        def short_second_chunk(**kwargs):
            f = make_temp(**kwargs)
            write = f.write
            f.write = lambda data: write(data[:-1] if data == b'tail' else data)
            return f

        before = set(objects.iterdir())
        with patch.object(tempfile, 'NamedTemporaryFile', short_second_chunk):
            with self.assertRaisesRegex(OSError, 'short snapshot write'):
                store.publish(self.root, 'ws', payload, self.old)
        self.assertEqual(set(objects.iterdir()), before)
        self.assertEqual(store.current(self.root / 'heads/ws'), self.old)
        digest = store.publish(self.root, 'ws', payload, self.old)
        with patch.object(tempfile, 'NamedTemporaryFile', short_second_chunk):
            with self.assertRaisesRegex(OSError, 'short snapshot write'):
                store.restore_digest(self.root, digest, dest)
        self.assertEqual(dest.read_bytes(), b'previous receiver')
        self.assertEqual(list(dest.parent.glob('.stage-*')), [])
        store.restore_digest(self.root, digest, dest)
        self.assertEqual(dest.read_bytes(), payload)

    def test_short_head_write_preserves_previous_head(self):
        make_temp = tempfile.NamedTemporaryFile

        def partial_head(**kwargs):
            f = make_temp(**kwargs)
            if kwargs['dir'] == self.root / 'heads':
                write = f.write
                f.write = lambda data: write(data[:-1])
            return f

        with patch.object(tempfile, 'NamedTemporaryFile', partial_head):
            with self.assertRaisesRegex(OSError, 'short workspace head write'):
                store.publish(self.root, 'ws', b'new', self.old)
        self.assertEqual(store.read(self.root, 'ws'), b'old')
        self.assertEqual(list((self.root / 'heads').glob('.stage-*')), [])
        store.publish(self.root, 'ws', b'new', self.old)
        self.assertEqual(store.read(self.root, 'ws'), b'new')

    def test_before_replace(self):
        self.crash('before-replace', b'old')

    def test_cli_bounds_source_and_existing_object_reads(self):
        payload = b'x' * (2 << 20) + b'z'
        digest = hashlib.sha256(payload).hexdigest()
        source = self.root.parent / 'export.img'
        source.write_bytes(payload)
        obj = self.root / 'objects' / digest
        seen = set()
        original_open = Path.open

        def guarded_open(path, *args, **kwargs):
            stream = original_open(path, *args, **kwargs)
            if path in (source, obj) and args == ('rb',):
                seen.add(path)
                original_read = stream.read

                def bounded(size=-1):
                    self.assertTrue(0 < size <= 1 << 20)
                    return original_read(size)
                stream.read = bounded
            return stream

        argv = [store.__file__, 'publish', str(self.root), 'ws', str(source), '--expected', self.old]
        with patch.object(Path, 'open', guarded_open), patch.object(sys, 'argv', argv), \
                patch('sys.stdout', new_callable=io.StringIO) as output:
            for option in ('--expected', '--expected-head'):
                argv[-2] = option
                runpy.run_path(store.__file__, run_name='__main__')
            self.assertEqual(output.getvalue().splitlines(), [digest, digest])
            self.assertEqual(seen, {source, obj})
            with obj.open('r+b') as f:
                f.seek(-1, os.SEEK_END)
                f.write(b'!')
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                runpy.run_path(store.__file__, run_name='__main__')
        self.assertEqual(list(obj.parent.glob('.stage-*')), [])

    def test_source_failure_preserves_store_and_retry_succeeds(self):
        source = io.BytesIO()
        with patch.object(source, 'read', side_effect=[b'partial', OSError('source failed')]), \
                self.assertRaisesRegex(OSError, 'source failed'):
            store.publish_stream(self.root, 'ws', source, self.old)
        self.assertEqual(store.read(self.root, 'ws'), b'old')
        self.assertEqual(list((self.root / 'objects').iterdir()), [self.root / 'objects' / self.old])
        store.publish_stream(self.root, 'ws', io.BytesIO(b'complete'), self.old)
        self.assertEqual(store.read(self.root, 'ws'), b'complete')

    def test_after_replace(self):
        self.crash('after-replace', b'new')

    def test_lost_reply_retry_cannot_rewind_later_head(self):
        peer = store.publish(self.root, 'peer', b'peer')
        writer = multiprocessing.Process(target=die_at, args=(self.root, self.old, 'after-replace'))
        writer.start()
        try:
            writer.join(5)
            self.assertEqual(writer.exitcode, 81)
            visible = hashlib.sha256(b'new').hexdigest()
            self.assertEqual(store.read(self.root, 'ws'), b'new')
            store.publish(self.root, 'ws', b'later', visible)
            with self.assertRaisesRegex(ValueError, '^workspace head changed$'):
                store.publish(self.root, 'ws', b'new', self.old)
            self.assertEqual(store.read(self.root, 'ws'), b'later')
            self.assertEqual(store.verified(self.root, visible), b'new')
            self.assertEqual(store.read(self.root, 'peer'), b'peer')
            self.assertEqual(store.verified(self.root, peer), b'peer')
        finally:
            if writer.is_alive():
                writer.kill()
            writer.join()

    def test_legacy_exclusive_writer_excluded_through_head_replacement(self):
        points = []
        with (self.root / 'writer.lock').open('ab') as legacy:
            def probe(point):
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(legacy, fcntl.LOCK_EX | fcntl.LOCK_NB)
                points.append((point, store.read(self.root, 'ws')))

            store.publish(self.root, 'ws', b'new', self.old, probe)
            fcntl.flock(legacy, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertEqual(points, [('before-replace', b'old'), ('after-replace', b'new')])

    def test_peer_can_publish_while_first_head_is_pending(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event

        entered, release = Event(), Event()

        def pause(point):
            if point == 'before-replace':
                entered.set()
                self.assertTrue(release.wait(10))

        with ThreadPoolExecutor(2) as pool:
            first = pool.submit(store.publish, self.root, 'ws', b'shared', self.old, pause)
            try:
                self.assertTrue(entered.wait(5))
                peer = pool.submit(store.publish, self.root, 'peer', b'shared')
                digest = peer.result(timeout=5)
                self.assertEqual(store.read(self.root, 'peer'), b'shared')
                self.assertEqual(store.read(self.root, 'ws'), b'old')
            finally:
                release.set()
            self.assertEqual(first.result(timeout=5), digest)

    def test_crashed_publisher_preserves_acknowledged_peer_object(self):
        import signal
        entered, release = multiprocessing.Event(), multiprocessing.Event()
        writer = multiprocessing.Process(target=pause_publication,
                                         args=(self.root, self.old, entered, release))
        writer.start()
        try:
            self.assertTrue(entered.wait(5))
            # A different shard acknowledges the already-linked object while
            # the original publisher has not yet replaced its workspace head.
            pin = store.publish(self.root, 'peer', b'shared')
            writer.kill()
            writer.join(5)
            self.assertEqual(writer.exitcode, -signal.SIGKILL)
            self.assertEqual(store.read(self.root, 'ws'), b'old')
            self.assertEqual(store.read(self.root, 'peer'), b'shared')
            self.assertEqual(store.publish(self.root, 'ws', b'shared', self.old), pin)
            store.publish(self.root, 'peer', b'successor', pin)
            destination = self.root.parent / 'restored'
            store.restore_digest(self.root, pin, destination)
            self.assertEqual(destination.read_bytes(), b'shared')
            self.assertEqual(store.verified(self.root, self.old), b'old')
        finally:
            if writer.is_alive():
                writer.kill()
            writer.join()

    def test_competing_writers_ack_exactly_one_successor(self):
        gate = multiprocessing.Barrier(2)
        payloads = (b'left', b'right')
        writers = [multiprocessing.Process(target=compete, args=(self.root, self.old, p, gate))
                   for p in payloads]
        try:
            for writer in writers:
                writer.start()
            for writer in writers:
                writer.join(12)
            codes = [writer.exitcode for writer in writers]
            self.assertCountEqual(codes, [0, 17])
            self.assertEqual(store.read(self.root, 'ws'), payloads[codes.index(0)])
            self.assertEqual(store.verified(self.root, self.old), b'old')
        finally:
            for writer in writers:
                if writer.is_alive():
                    writer.kill()
                    writer.join()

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

    def test_existing_object_retry_syncs_before_advancing_head(self):
        digest = hashlib.sha256(b'new').hexdigest()
        sync = store.syncdir
        def fail_objects(path):
            if path == self.root / 'objects':
                raise OSError('object sync unavailable')
            sync(path)
        with patch.object(store, 'syncdir', fail_objects):
            for _ in range(2):
                with self.assertRaisesRegex(OSError, 'object sync unavailable'):
                    store.publish(self.root, 'ws', b'new', self.old)
                self.assertEqual(store.verified(self.root, digest), b'new')
                self.assertEqual(store.current(store.headpath(self.root, 'ws')), self.old)
        self.assertEqual(store.publish(self.root, 'ws', b'new', self.old), digest)
        self.assertEqual(store.read(self.root, 'ws'), b'new')

    def test_visible_successor_retry_requires_head_sync(self):
        sync = store.syncdir
        def fail_heads(path):
            if path == self.root / 'heads':
                raise OSError('head sync unavailable')
            sync(path)
        with patch.object(store, 'syncdir', fail_heads):
            with self.assertRaisesRegex(OSError, 'head sync unavailable'):
                store.publish(self.root, 'ws', b'new', self.old)
            self.assertEqual(store.read(self.root, 'ws'), b'new')
            # The successor is visible, but neither a second rename nor a
            # successful read substitutes for syncing its directory on retry.
            with patch.object(store.os, 'replace', side_effect=AssertionError('redundant rename')):
                with self.assertRaisesRegex(OSError, 'head sync unavailable'):
                    store.publish(self.root, 'ws', b'new', self.old)
        with patch.object(store.os, 'replace', side_effect=AssertionError('redundant rename')):
            self.assertEqual(store.publish(self.root, 'ws', b'new', self.old),
                             hashlib.sha256(b'new').hexdigest())

    def test_damage_fails_closed(self):
        (self.root / 'objects' / self.old).write_bytes(b'corrupt')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            store.read(self.root, 'ws')

        dest = self.root.parent / 'receiver.img'
        dest.write_bytes(b'known good')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            store.restore_file(self.root, 'ws', dest)
        self.assertEqual(dest.read_bytes(), b'known good')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            store.publish(self.root, 'ws', b'old')
        (self.root / 'heads/ws').write_text('../wrong')
        with self.assertRaisesRegex(ValueError, 'malformed'):
            store.read(self.root, 'ws')

    def test_bad_object_id_refused_before_io(self):
        dest = self.root.parent / 'receiver.img'
        with patch.object(Path, 'open', side_effect=AssertionError('opened malformed object')), \
             patch.object(store, 'stage_with', side_effect=AssertionError('staged malformed object')):
            for digest in [None, '', 'a' * 63, 'A' * 64, 'a' * 64 + '\n']:
                with self.subTest(digest=digest):
                    with self.assertRaisesRegex(ValueError, 'invalid expected digest'):
                        store.verified(self.root, digest)
                    with self.assertRaisesRegex(ValueError, 'invalid expected digest'):
                        store.restore_digest(self.root, digest, dest)

    def test_in_memory_verified_read_uses_bounded_chunks(self):
        data = b'x' * store.CHUNK_SIZE + b'y'
        digest = store.publish(self.root, 'ws', data, self.old)
        obj = store.object_path(self.root, digest)
        for valid in (True, False):
            if not valid:
                obj.write_bytes(data[:-1] + b'z')
            with obj.open('rb') as source, patch.object(Path, 'open', return_value=source), \
                    patch.object(source, 'read', wraps=source.read) as read:
                if valid:
                    self.assertEqual(store.verified(self.root, digest), data)
                else:
                    with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                        store.verified(self.root, digest)
                self.assertEqual([c.args for c in read.call_args_list], [(store.CHUNK_SIZE,)] * 3)

    def test_restore_destination_atomic_and_retryable(self):
        dest = self.root.parent / 'receiver.img'
        dest.write_bytes(b'prior receiver image')
        with patch.object(store.os, 'replace', side_effect=OSError('replace failed')), self.assertRaises(OSError):
            store.restore_file(self.root, 'ws', dest)
        self.assertEqual(dest.read_bytes(), b'prior receiver image')
        with patch.object(store, 'syncdir', side_effect=OSError('sync failed')), self.assertRaises(OSError):
            store.restore_file(self.root, 'ws', dest)
        self.assertEqual(dest.read_bytes(), b'old')
        store.restore_file(self.root, 'ws', dest)
        self.assertEqual(dest.read_bytes(), b'old')
        self.assertEqual(list(dest.parent.glob('.stage-*')), [])

    def test_receiver_death_after_first_chunk_preserves_destination(self):
        payload = b'x' * store.CHUNK_SIZE + b'last chunk'
        digest = store.publish(self.root, 'ws', payload, self.old)
        dest = self.root.parent / 'receiver.img'
        dest.write_bytes(b'prior receiver')
        child = multiprocessing.Process(target=die_during_restore, args=(self.root, digest, dest))
        child.start()
        try:
            child.join(10)
            self.assertEqual(child.exitcode, 82)
        finally:
            if child.is_alive():
                child.kill()
                child.join()
        self.assertEqual(dest.read_bytes(), b'prior receiver')
        # Even after the head moves, retry selects the original pinned object,
        # not the incomplete staging file or the new head.
        store.publish(self.root, 'ws', b'later', digest)
        store.restore_digest(self.root, digest, dest)
        self.assertEqual(dest.read_bytes(), payload)
        self.assertEqual(store.read(self.root, 'ws'), b'later')

    def test_receiver_stage_sync_failure_does_not_leak_on_retry(self):
        dest = self.root.parent / 'receiver.img'
        dest.write_bytes(b'prior receiver image')
        with patch.object(store.os, 'fsync', side_effect=OSError('stage sync failed')):
            for _ in range(2):
                with self.assertRaisesRegex(OSError, 'stage sync failed'):
                    store.restore_file(self.root, 'ws', dest)
                self.assertEqual(dest.read_bytes(), b'prior receiver image')
                self.assertEqual(list(dest.parent.glob('.stage-*')), [])
        store.restore_file(self.root, 'ws', dest)
        self.assertEqual(dest.read_bytes(), b'old')

    def test_pinned_receiver_requires_directory_sync_even_on_retry(self):
        dest = self.root.parent / 'receiver.img'
        dest.write_bytes(b'previous')
        store.publish(self.root, 'ws', b'later', self.old)
        with patch.object(store, 'syncdir', side_effect=OSError('receiver sync failed')) as sync:
            for _ in range(2):
                with self.assertRaisesRegex(OSError, 'receiver sync failed'):
                    store.restore_digest(self.root, self.old, dest)
                sync.assert_called_once_with(dest.parent)
                sync.reset_mock()
                self.assertEqual(dest.read_bytes(), b'old')  # Visible, not acknowledged.
                self.assertEqual(list(dest.parent.glob('.stage-*')), [])
        store.restore_digest(self.root, self.old, dest)
        self.assertEqual(dest.read_bytes(), b'old')
        self.assertEqual(store.read(self.root, 'ws'), b'later')

    def test_multichunk_receiver_checks_last_byte_before_replace(self):
        payload = b'a' * (2 << 20) + b'z'
        digest = store.publish(self.root, 'ws', payload, self.old)
        obj = self.root / 'objects' / digest
        dest = self.root.parent / 'receiver.img'
        dest.write_bytes(b'previous')
        with obj.open('r+b') as f:
            f.seek(-1, os.SEEK_END)
            f.write(b'x')
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('whole-object read')):
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                store.restore_file(self.root, 'ws', dest)
            with dest.open('rb') as f:
                self.assertEqual(f.read(), b'previous')
            self.assertEqual(list(dest.parent.glob('.stage-*')), [])
            obj.write_bytes(payload)
            store.restore_file(self.root, 'ws', dest)
        self.assertEqual(dest.read_bytes(), payload)


if __name__ == '__main__':
    unittest.main()
