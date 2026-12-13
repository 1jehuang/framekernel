#!/usr/bin/env python3
"""Exercise live-worker staging validation without a real boot image."""
import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


CHECKER = Path(__file__).with_name('check-live-worker-inputs.py')
OFFSET = 100 * 512
EFI = b'test bootloader'
WORKER = b'test worker'
EFI_SHA = hashlib.sha256(EFI).hexdigest()
WORKER_SHA = hashlib.sha256(WORKER).hexdigest()


class LiveWorkerInputs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.stage = Path(tmp.name)
        self.efi = self.stage / 'esp/EFI/BOOT/BOOTX64.EFI'
        self.worker = self.stage / 'root/bin/jcode'
        self.archive = self.stage / 'root.tar'
        self.disk = self.stage / 'nvme.img'
        for path, data in ((self.efi, EFI), (self.worker, WORKER)):
            path.parent.mkdir(parents=True)
            path.write_bytes(data)
        self.worker.chmod(0o755)
        self.pack(WORKER)

    def pack(self, *payloads):
        # Keep disk and archive identical even for invalid archive members.
        with tarfile.open(self.archive, 'w', format=tarfile.USTAR_FORMAT) as tar:
            for data in payloads:
                member = tarfile.TarInfo('bin/jcode')
                member.mode = 0o755
                if data is None:
                    member.type = tarfile.SYMTYPE
                    member.linkname = 'other'
                    tar.addfile(member)
                else:
                    member.size = len(data)
                    tar.addfile(member, io.BytesIO(data))
        self.disk.write_bytes(bytes(OFFSET) + self.archive.read_bytes() + bytes(4096))

    def check_inputs(self, *args, valid=False, efi_sha=EFI_SHA, worker_sha=WORKER_SHA):
        result = subprocess.run(
            [sys.executable, CHECKER, self.stage, efi_sha, worker_sha, *args],
            capture_output=True, text=True, timeout=10,
        )
        output = result.stdout + result.stderr
        self.assertNotIn('Traceback', output)
        if valid:
            self.assertEqual(result.returncode, 0, output)
        else:
            self.assertGreater(result.returncode, 0, output)
        return result.stdout

    def test_matching_disk_and_archive_substitution_changes_receipt(self):
        before = self.check_inputs(valid=True)
        with tarfile.open(self.archive, 'a') as tar:
            tar.addfile(tarfile.TarInfo('workspace/extra'))
        data = self.archive.read_bytes()
        self.disk.write_bytes(bytes(OFFSET) + data)
        after = self.check_inputs(valid=True)
        self.assertIn(hashlib.sha256(data).hexdigest(), after)
        self.assertNotEqual(before, after)

    def test_matching_inputs_with_disk_padding(self):
        self.check_inputs(valid=True)

    def replacement_media(self):
        media = self.stage / 'replacement'
        shutil.copytree(self.stage / 'root', media / 'root')
        shutil.copyfile(self.archive, media / 'root.tar')
        shutil.copyfile(self.disk, media / 'disk')
        return media

    def test_xboot_media_with_only_efi_in_stage(self):
        media = self.replacement_media()
        shutil.rmtree(self.stage / 'root')
        self.archive.unlink()
        self.disk.unlink()
        self.check_inputs('--xboot-media', media, valid=True)

    def test_xboot_media_never_falls_back_to_stage(self):
        media = self.replacement_media()
        for name in ('root/bin/jcode', 'root.tar', 'disk'):
            with self.subTest(missing=name):
                path = media / name
                saved = path.rename(media / 'saved')
                self.check_inputs('--xboot-media', media)
                saved.rename(path)

    def test_xboot_media_checks_stage_efi(self):
        media = self.replacement_media()
        self.efi.write_bytes(EFI.upper())
        self.check_inputs('--xboot-media', media)

    def test_xboot_media_corrupt_disk(self):
        media = self.replacement_media()
        self.corrupt_disk(media / 'disk')
        self.check_inputs('--xboot-media', media)

    def test_wrong_efi(self):
        self.efi.write_bytes(EFI.upper())
        self.check_inputs()

    def test_wrong_loose_worker(self):
        self.worker.write_bytes(WORKER.upper())
        self.check_inputs()

    def test_wrong_archived_worker(self):
        self.pack(WORKER.upper())
        self.check_inputs()

    def test_duplicate_worker_even_when_identical(self):
        self.pack(WORKER, WORKER)
        self.check_inputs()

    def test_symlink_worker(self):
        self.pack(None)
        self.check_inputs()

    def test_truncated_disk(self):
        with self.disk.open('r+b') as disk:
            disk.truncate(OFFSET + self.archive.stat().st_size - 1)
        self.check_inputs()

    def test_archive_one_sector_late(self):
        disk = self.disk.read_bytes()
        self.disk.write_bytes(bytes(512) + disk[:-512])
        self.check_inputs()

    def corrupt_disk(self, path):
        disk = bytearray(path.read_bytes())
        disk[OFFSET + 512] ^= 1
        path.write_bytes(disk)

    def test_disk_only_corruption(self):
        self.corrupt_disk(self.disk)
        self.check_inputs()

    def test_malformed_digests(self):
        for field in ('efi_sha', 'worker_sha'):
            for digest in ('0' * 63, 'z' * 64):
                with self.subTest(field=field, digest=digest):
                    self.check_inputs(**{field: digest})


if __name__ == '__main__':
    unittest.main()
