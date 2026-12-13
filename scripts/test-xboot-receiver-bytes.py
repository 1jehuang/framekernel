"""Exercise the offline receipt checker independently of the boot runner."""
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest

CHECKER = Path(__file__).with_name('check-xboot-receiver-bytes.py')
check = runpy.run_path(str(CHECKER))['check']


class ReceiverBytes(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.run_dir = Path(tmp.name)
        self.payload = b'sealed snapshot fixture'
        self.digest = hashlib.sha256(self.payload).hexdigest()
        for directory in ('store/objects', 'store/heads'):
            (self.run_dir / directory).mkdir(parents=True)
        for name in ('published.digest', 'store/heads/workspace'):
            (self.run_dir / name).write_text(self.digest + '\n')
        for name in ('export.img', 'store/objects/' + self.digest):
            (self.run_dir / name).write_bytes(self.payload)
        for boot in range(2, 6):
            self.stage(boot, [self.payload])

    def stage(self, boot, payloads):
        with tarfile.open(self.run_dir / f'rootfs{boot}.tar', 'w') as archive:
            for payload in payloads:
                member = tarfile.TarInfo('xboot/in.img')
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))

        self.write_disk(boot)

    def write_disk(self, boot, lba=100):
        data = (self.run_dir / f'rootfs{boot}.tar').read_bytes()
        disk = self.run_dir / f'nvme{boot}.img'
        disk.write_bytes(b'P' * (512 * lba) + data + b'S' * 512)
        return disk

    def test_disk_offset(self):
        for lba in (99, 101):
            with self.subTest(lba=lba):
                self.write_disk(3, lba)
                with self.assertRaisesRegex(ValueError, 'nvme3.img: .*mismatch'):
                    check(self.run_dir)

    def test_disk_payload_corruption(self):
        for boot in range(2, 6):
            with self.subTest(boot=boot):
                disk = self.write_disk(boot)
                with disk.open('r+b') as out:
                    out.seek(512 * 101)  # first member after its header
                    out.write(b'!')
                with self.assertRaisesRegex(ValueError, f'nvme{boot}.img: .*mismatch'):
                    check(self.run_dir)
                self.write_disk(boot)

    def test_disk_through_last_tar_byte(self):
        tar = self.run_dir / 'rootfs5.tar'
        with tar.open('ab') as out:
            out.write(bytes(1 << 20))  # padding beyond the first comparison chunk
        disk = self.write_disk(5)
        end = 512 * 100 + tar.stat().st_size
        with disk.open('r+b') as out:
            out.truncate(end)
        self.assertEqual(check(self.run_dir), self.digest)
        with disk.open('r+b') as out:
            out.seek(end - 1)
            out.write(b'!')
        with self.assertRaisesRegex(ValueError, 'nvme5.img: .*mismatch'):
            check(self.run_dir)
        with disk.open('r+b') as out:
            out.truncate(end - 1)
        with self.assertRaisesRegex(ValueError, 'nvme5.img: truncated'):
            check(self.run_dir)

    def cli(self):
        return subprocess.run([sys.executable, CHECKER, self.run_dir],
                              capture_output=True, text=True)

    def test_cli_intact(self):
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f'xboot: receiver bytes verified: {self.digest}')

    def test_cli_damaged_archive(self):
        path = self.run_dir / 'rootfs5.tar'
        intact = path.read_bytes()
        for data in (None, b'bad header', intact[:513], intact[:1536]):
            with self.subTest(length=None if data is None else len(data)):
                if data is None:
                    path.unlink()
                else:
                    path.write_bytes(data)
                result = self.cli()
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stderr, r'rootfs5\.tar|boot 5')
                self.assertNotIn('Traceback', result.stderr + result.stdout)
                self.assertNotIn('receiver bytes verified', result.stderr + result.stdout)

    def test_all_receivers(self):
        self.assertEqual(check(self.run_dir), self.digest)
        for boot in range(2, 6):
            for payloads, reason in (([], 'missing'), ([b'substitute'], 'wrong'),
                                     ([self.payload] * 2, 'ambiguous')):
                with self.subTest(boot=boot, reason=reason):
                    self.stage(boot, payloads)
                    with self.assertRaisesRegex(ValueError, f'boot {boot}: {reason}'):
                        check(self.run_dir)
            self.stage(boot, [self.payload])

    def test_contiguous_member_is_not_guest_regular_file(self):
        with tarfile.open(self.run_dir / 'rootfs4.tar', 'w') as archive:
            member = tarfile.TarInfo('xboot/in.img')
            member.type = tarfile.CONTTYPE
            member.size = len(self.payload)
            archive.addfile(member, io.BytesIO(self.payload))
        with self.assertRaisesRegex(ValueError, 'boot 4: ambiguous receiver image'):
            check(self.run_dir)

    def test_nonregular_receiver_member(self):
        for kind in (tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE):
            for order in ('only', 'before', 'after'):
                with self.subTest(kind=kind, order=order):
                    regular = tarfile.TarInfo('xboot/in.img')
                    regular.size = len(self.payload)
                    other = tarfile.TarInfo(regular.name)
                    other.type = kind
                    if kind != tarfile.DIRTYPE:
                        other.linkname = 'other-file'
                    with tarfile.open(self.run_dir / 'rootfs4.tar', 'w') as archive:
                        if order == 'after':
                            archive.addfile(regular, io.BytesIO(self.payload))
                        archive.addfile(other)
                        if order == 'before':
                            archive.addfile(regular, io.BytesIO(self.payload))
                    with self.assertRaisesRegex(ValueError, 'boot 4: ambiguous receiver image'):
                        check(self.run_dir)

    def test_alias_cannot_hide_a_second_image(self):
        for alias in ('./xboot/in.img', 'xboot/./in.img', 'xboot//in.img'):
            for names in ((alias, 'xboot/in.img'), ('xboot/in.img', alias)):
                with self.subTest(names=names):
                    with tarfile.open(self.run_dir / 'rootfs3.tar', 'w') as archive:
                        for name in names:
                            data = self.payload if name == 'xboot/in.img' else b'other bytes'
                            member = tarfile.TarInfo(name)
                            member.size = len(data)
                            archive.addfile(member, io.BytesIO(data))
                    with self.assertRaisesRegex(ValueError, 'boot 3: noncanonical'):
                        check(self.run_dir)

    def test_explicit_receiver_ancestor(self):
        for name in ('xboot', './xboot', '/xboot//.'):
            for kind in (tarfile.REGTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE):
                for ancestor_first in (True, False):
                    with self.subTest(name=name, kind=kind, ancestor_first=ancestor_first):
                        ancestor = tarfile.TarInfo(name)
                        ancestor.type = kind
                        if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                            ancestor.linkname = 'elsewhere'
                        image = tarfile.TarInfo('xboot/in.img')
                        image.size = len(self.payload)
                        entries = [(ancestor, None), (image, io.BytesIO(self.payload))]
                        with tarfile.open(self.run_dir / 'rootfs2.tar', 'w') as archive:
                            for member, data in entries if ancestor_first else reversed(entries):
                                archive.addfile(member, data)
                        if kind == tarfile.DIRTYPE:
                            self.write_disk(2)
                            self.assertEqual(check(self.run_dir), self.digest)
                        else:
                            with self.assertRaisesRegex(ValueError, 'boot 2: non-directory receiver ancestor'):
                                check(self.run_dir)

    def test_publication_chain(self):
        for name in ('published.digest', 'store/heads/workspace', 'export.img',
                     'store/objects/' + self.digest):
            with self.subTest(name=name):
                path = self.run_dir / name
                original = path.read_bytes()
                path.write_bytes(b'0' * 64 + b'\n')
                with self.assertRaises(ValueError):
                    check(self.run_dir)
                path.write_bytes(original)


if __name__ == '__main__':
    unittest.main()
