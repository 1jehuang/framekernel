"""Mutation controls for the linked usercopy SMAP window decoder."""
from pathlib import Path
import runpy
import unittest

window = runpy.run_path(str(Path(__file__).with_name('verify-efi-usercopy.py')))['window_flag']
# .text-relative flag at 39 (7+32 == 25+14).
valid = bytes.fromhex('803d2000000000 7403 0f01cb fc e800000000 803d0e00000000 7403 0f01ca')


class Window(unittest.TestCase):
    def test_guarded_copy(self):
        self.assertEqual(window(valid, 13), 39)

    def test_mutations(self):
        for index in (2, 6, 8, 11, 12, 20, 24, 26, 29):
            with self.subTest(index=index), self.assertRaises(ValueError):
                wrong = bytearray(valid)
                wrong[index] ^= 1
                window(wrong, 13)


if __name__ == '__main__':
    unittest.main()
