from pathlib import Path
import runpy
import unittest

checker = runpy.run_path(str(Path(__file__).with_name('check-smp4-ring3.py')))


class Ring3Result(unittest.TestCase):
    def test_unambiguous_success(self):
        ok = checker['PASS']
        passed = checker['passed']
        self.assertTrue(passed(b'boot\r\n' + ok + b'\r\n'))
        for bad in (b'', ok + b' FAILED', ok + b'\n' + ok,
                    ok + b'\n' + ok.replace(b'0 on wrong', b'1 on wrong'),
                    checker['PREFIX'] + b' ELF load failed on CPU 2\n' + ok):
            with self.subTest(serial=bad):
                self.assertFalse(passed(bad))


if __name__ == '__main__':
    unittest.main()
