"""Mutation controls for the linked usercopy SMAP window decoder."""
from pathlib import Path
import runpy
import unittest

gate = runpy.run_path(str(Path(__file__).with_name('verify-efi-usercopy.py')))
window = gate['window_flag']
# .text-relative flag at 39 (7+32 == 25+14).
valid = bytes.fromhex('803d2000000000 7403 0f01cb fc e800000000 803d0e00000000 7403 0f01ca')


class Identity(unittest.TestCase):
    def test_pair(self):
        guid = '{C70A61F7-2935-B248-4C4C-44205044422E}'
        info = f'  PDBGUID: {guid}\n  PDBAge: 1\n'
        summary = f'  GUID: {guid}\n  Age: 1\n'
        gate['check_debug_identity'](info, summary)
        for key, changed in [('Age', summary.replace('Age: 1', 'Age: 2')),
                             ('GUID', summary.replace('C70A', 'A70A'))]:
            with self.subTest(key=key), self.assertRaisesRegex(SystemExit, key):
                gate['check_debug_identity'](info, changed)
        for pe, symbols in [(info, ''), ('', summary), (info + info, summary), (info, summary + summary)]:
            with self.subTest(pe=pe, symbols=symbols), self.assertRaises(ValueError):
                gate['check_debug_identity'](pe, symbols)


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
