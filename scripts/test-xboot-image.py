import runpy
import unittest
from pathlib import Path

extract = runpy.run_path(str(Path(__file__).with_name('extract-xboot-image.py')))['extract']


class ImageCapture(unittest.TestCase):
    def test_size_limits_and_framing_fail_before_publication(self):
        for header, reason in ((b'XBOOT-IMG n=4096', 'outside'),
                               (b'XBOOT-IMG n=67108865', 'outside'),
                               (b'XBOOT-IMG n=04097', 'malformed'),
                               (b'XBOOT-IMG n=-4097', 'malformed')):
            with self.subTest(header=header), self.assertRaisesRegex(ValueError, reason):
                extract([header])
        frame = [b'XBOOT-IMG n=8192', *([b'01' * 2048] * 4), b'XBOOT-END']
        self.assertEqual(extract(frame), b'\x01' * 8192)
        for lines in ([b'XBOOT-END', *frame], [*frame, b'XBOOT-END'],
                      [*frame[:-1], b'01', frame[-1]], [*frame[:2], *frame]):
            with self.assertRaises(ValueError):
                extract(lines)

    def test_serial_frame(self):
        frame = [b'XBOOT-IMG n=4097\r\n', b'ab'*2048, b'ab'*2048, b'ab', b'XBOOT-END']
        self.assertEqual(extract(frame), b'\xab'*4097)
        for bad in (frame[:-1], frame+frame, frame[:2]+[b'noise']+frame[2:],
                    frame[:3]+[b'az', frame[-1]], frame[:-2]+frame[-1:]):
            with self.subTest(), self.assertRaises(ValueError):
                extract(bad)


if __name__ == '__main__':
    unittest.main()
