"""Analysis-carrier boundaries and independent GNU loader inspection."""
from pathlib import Path
import hashlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from m1fw.analysis_elf import Region, build_elf, firmware_elf

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / 'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'


class AnalysisCarrierTests(unittest.TestCase):
    def test_noncontiguous_mappings_do_not_fill_unknown_ram(self):
        elf, metadata = build_elf([Region('.text', 0x2000, b'CODE', executable=True),
                                   Region('.data', 0xc09b0000, b'DATA', writable=True)], entry=0x2000)
        self.assertLess(len(elf), 1024)
        header = struct.unpack_from('<16sHHIIIIIHHHHHH', elf)
        self.assertEqual((header[2], header[4], header[10]), (40, 0x2000, 2))
        for index, expected in enumerate([(0x2000, b'CODE', 5), (0xc09b0000, b'DATA', 6)]):
            kind, offset, vma, physical, size, memory_size, flags, align = struct.unpack_from('<8I', elf, 52 + 32*index)
            self.assertEqual((kind, vma, physical, size, memory_size, flags, align),
                             (1, expected[0], expected[0], 4, 4, expected[2], 4))
            self.assertEqual(elf[offset:offset+size], expected[1])
        self.assertEqual([x['vma'] for x in metadata], [0x2000, 0xc09b0000])

    def test_reject_overlap_wrap_bad_entry_and_reserved_name(self):
        for regions, entry in [([], 0), ([Region('.text', 0xfffffffC, bytes(8), True)], 0xfffffffC),
                                ([Region('.text', 0x2000, bytes(8), True), Region('.data', 0x2004, bytes(8))], 0x2000),
                                ([Region('.data', 0x2000, b'data')], 0x2000),
                                ([Region('.shstrtab', 0x2000, b'code', True)], 0x2000)]:
            with self.assertRaises(ValueError):
                build_elf(regions, entry=entry)

    @unittest.skipUnless(FIXTURE.exists() and shutil.which('arm-none-eabi-readelf'), 'factory/binutils unavailable')
    def test_factory_known_hashes_and_independent_readelf(self):
        elf, report = firmware_elf(FIXTURE.read_bytes())
        by_name = {entry['name']: entry for entry in report['mappings']}
        self.assertEqual(set(by_name), {'.vector', '.itcm', '.secinfo', '.syscall', '.text', '.rodata', '.data'})
        self.assertEqual(by_name['.text']['sha256'], 'd4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65')
        self.assertEqual(by_name['.rodata']['sha256'], '128e19ea68225c984d26e241977dabd7bbdc1ba8a48d137f1748f65ce8197fea')
        self.assertEqual(by_name['.data']['sha256'], '0938ef223fdf0b48b72851b9f909e8b88c46ce6445fd3edcc29afdbd289c71a4')
        for entry in by_name.values():
            self.assertEqual(hashlib.sha256(elf[entry['file_offset']:entry['file_offset']+entry['length']]).hexdigest(), entry['sha256'])
        with tempfile.TemporaryDirectory(prefix='m1-elf-') as temporary:
            path = Path(temporary) / 'model.elf'; path.write_bytes(elf)
            run = subprocess.run(['arm-none-eabi-readelf', '--wide', '-h', '-l', '-S', str(path)],
                                  check=True, capture_output=True, text=True)
            self.assertEqual(run.stderr, '')
            self.assertIn('ARM', run.stdout)
            self.assertIn('0xc09b0000', run.stdout)
            self.assertEqual(sum(line.lstrip().startswith('LOAD ') for line in run.stdout.splitlines()), 7)


if __name__ == '__main__':
    unittest.main()
