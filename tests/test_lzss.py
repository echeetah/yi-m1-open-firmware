"""Boundary, independent C, and compressor overlap regression checks."""
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from m1fw.lzss import DecodeError, decode, encode


class ModelTests(unittest.TestCase):
    def test_vectors(self):
        for packed, expected in [(b'\xffABC', b'ABC'), (b'\x00\x00\x00', bytes(3)),
                                 (b'\x01A\xee\xff', b'A' * 19),
                                 (b'\xffABCDEFGH\xffIJKLMNOP\x03QR\xfe\xf3',
                                  b'ABCDEFGHIJKLMNOPQRQRQRQR'), (bytes(17), bytes(24))]:
            self.assertEqual(decode(packed, len(expected)).data, expected)

    def test_explicit_bounds(self):
        self.assertEqual(decode(b'', 0).consumed, 0)
        result = decode(b'\x01A\xee\xff', 3)
        self.assertEqual((result.data, result.consumed, result.clipped_final_token), (b'AAA', 4, 16))
        with self.assertRaises(DecodeError):
            decode(b'\x01A\xee\xff', 3, reject_clipped=True)
        for raw in [b'', b'\xff', b'\x00\xee']:
            with self.assertRaises(DecodeError):
                decode(raw, 3)
        for length in [-1, 10**12]:
            with self.assertRaises(ValueError):
                decode(b'', length)

    def test_compressor_ring_wrap_overlap_and_random(self):
        rng = random.Random(123)
        seed = rng.randbytes(4096)
        samples = [b'', b'A' * 9000, bytes(9000), bytes(range(256)) * 40,
                   seed + seed[-2:] + seed[:16], seed * 3]
        samples += [rng.randbytes(size) for size in (1, 2, 3, 17, 18, 19, 4095, 4096, 4097)]
        for sample in samples:
            with self.subTest(length=len(sample)):
                packed = encode(sample)
                decoded = decode(packed, len(sample), reject_clipped=True)
                self.assertEqual(decoded.data, sample)
                self.assertEqual(decoded.consumed, len(packed))

    @unittest.skipUnless(shutil.which('cc'), 'C compiler unavailable')
    def test_compressor_against_independent_c(self):
        rng = random.Random(789)
        samples = [b'A' * 10000, bytes(range(256)) * 33, rng.randbytes(8200)]
        with tempfile.TemporaryDirectory(prefix='m1-lzss-crosscheck-') as folder:
            folder = Path(folder)
            binary = folder / 'oracle'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
                            str(Path(__file__).parent / 'oracle/lzss_ref.c'), '-o', str(binary)], check=True)
            for sample in samples:
                packed = encode(sample)
                (folder / 'input').write_bytes(packed)
                subprocess.run([str(binary), str(folder / 'input'), str(folder / 'output'),
                                str(len(sample))], check=True, capture_output=True)
                self.assertEqual((folder / 'output').read_bytes(), sample)


if __name__ == '__main__':
    unittest.main()
