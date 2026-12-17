"""End-to-end factory provenance and filesystem boundary checks."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[2]
FIRMWARE = PROJECT / 'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'
ENV = dict(os.environ, PYTHONPATH=str(PROJECT / 'open-firmware/tools'))


@unittest.skipUnless(FIRMWARE.exists(), 'local factory fixture unavailable')
class CLITests(unittest.TestCase):
    def call(self, *arguments):
        return subprocess.run([sys.executable, '-m', 'm1fw', *map(str, arguments)],
                              env=ENV, capture_output=True, text=True)

    def test_factory_inspect_provenance(self):
        run = self.call('inspect', FIRMWARE)
        self.assertEqual(run.returncode, 0, run.stderr)
        report = json.loads(run.stdout)
        self.assertEqual(report['container_sha256'],
                         '360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2')
        self.assertEqual(len(report['sections']), 55)
        self.assertEqual(report['partition_table']['record_size'], 24)

    def test_extract_exact_hashes_and_refuse_overwrite(self):
        expected = {'text': 'd4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65',
                    'rodata': '128e19ea68225c984d26e241977dabd7bbdc1ba8a48d137f1748f65ce8197fea',
                    'data': '0938ef223fdf0b48b72851b9f909e8b88c46ce6445fd3edcc29afdbd289c71a4'}
        with tempfile.TemporaryDirectory(prefix='m1fw-cli-') as temporary:
            directory = Path(temporary) / 'extracted'
            run = self.call('extract', FIRMWARE, '--decoder', 'sequential', '--output', directory)
            self.assertEqual(run.returncode, 0, run.stderr)
            report = json.loads(run.stdout)
            self.assertEqual(report['hardware_equivalence'], 'not_verified')
            for name, digest in expected.items():
                self.assertEqual(hashlib.sha256((directory / (name + '.decompressed')).read_bytes()).hexdigest(), digest)
            before = (directory / 'provenance.json').read_bytes()
            again = self.call('extract', FIRMWARE, '--decoder', 'sequential', '--output', directory)
            self.assertEqual(again.returncode, 2)
            self.assertEqual((directory / 'provenance.json').read_bytes(), before)

    def test_decoder_choice_is_explicit_and_failure_creates_no_output(self):
        with tempfile.TemporaryDirectory(prefix='m1fw-invalid-') as temporary:
            directory = Path(temporary) / 'output'
            no_choice = self.call('extract', FIRMWARE, '--output', directory)
            self.assertEqual(no_choice.returncode, 2)
            self.assertFalse(directory.exists())
            invalid = Path(temporary) / 'invalid'
            invalid.write_bytes(b'not firmware')
            run = self.call('extract', invalid, '--decoder', 'sequential', '--output', directory)
            self.assertEqual(run.returncode, 2)
            self.assertFalse(directory.exists())


if __name__ == '__main__':
    unittest.main()
