"""Independent C decoder checks. No camera access and no firmware execution.

Run: python3 open-firmware/tests/test_oracle.py [-v]
The fixture comparisons bind exact .secinfo source and output lengths. Passing
means agreement of software models; the decoder's hardware semantics remain open.
"""
from pathlib import Path
import hashlib
import json
import os
import shutil
import shlex
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / 'agent-tasks/work/unpack_original'
AUDIT = ROOT / 'agent-tasks/audit-2026-10-16'
EVIDENCE = ROOT / 'open-firmware/evidence/decoder-oracle'
C_SOURCE = Path(__file__).resolve().parent / 'oracle/lzss_ref.c'


def section_record(raw, name):
    """Return uniquely named section descriptor's six preceding LE words."""
    marker = name.encode('ascii') + b'\0'
    candidates = []
    start = 0
    while (pos := raw.find(marker, start)) != -1:
        if pos >= 24 and (pos == 0 or raw[pos - 1] == 0):
            candidates.append((pos, struct.unpack_from('<6I', raw, pos - 24)))
        start = pos + 1
    if len(candidates) != 1:
        raise ValueError(f'Expected one exact descriptor {name}: {candidates}')
    pos, fields = candidates[0]
    return {'name_offset': pos, 'fields': list(fields), 'vma': fields[2], 'size': fields[3]}


def riff_invariants(raw, offset):
    """Bounds and PCM consistency check for one explicit embedded WAVE resource."""
    result = {'offset': offset, 'signature': raw[offset:offset + 12].hex(),
              'chunks': [], 'bounds_valid': False, 'pcm_consistent': False}
    if raw[offset:offset + 4] != b'RIFF' or raw[offset + 8:offset + 12] != b'WAVE':
        return result
    end = offset + 8 + struct.unpack_from('<I', raw, offset + 4)[0]
    result['declared_end'] = end
    if end > len(raw):
        return result
    cursor = offset + 12
    while cursor + 8 <= end:
        ident = raw[cursor:cursor + 4]
        size = struct.unpack_from('<I', raw, cursor + 4)[0]
        result['chunks'].append({'offset': cursor, 'id_hex': ident.hex(), 'size': size})
        if cursor + 8 + size > end:
            return result
        if ident == b'fmt ' and size >= 16:
            tag, channels, rate, avg_bytes, align, bits = struct.unpack_from('<HHIIHH', raw, cursor + 8)
            result['pcm'] = {'format': tag, 'channels': channels, 'sample_rate': rate,
                             'average_bytes_per_second': avg_bytes, 'block_align': align,
                             'bits_per_sample': bits}
            result['pcm_consistent'] = (tag == 1 and channels > 0 and bits > 0 and bits % 8 == 0
                                        and align == channels * bits // 8 and avg_bytes == rate * align)
        cursor += 8 + size + (size & 1)
    result['bounds_valid'] = cursor == end
    return result


class DecoderReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which(os.environ.get('CC', 'cc'))
        if compiler is None:
            raise unittest.SkipTest('C compiler unavailable')
        cls.directory = tempfile.TemporaryDirectory(prefix='yi-lzss-model-')
        cls.work = Path(cls.directory.name)
        cls.binary = cls.work / 'lzss_ref'
        subprocess.run([compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
                        *shlex.split(os.environ.get('CFLAGS', '')), str(C_SOURCE), '-o', str(cls.binary)], check=True)
        cls.compiler = subprocess.run([compiler, '--version'], capture_output=True,
                                      text=True, check=True).stdout.splitlines()[0]

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def decode(self, raw, expected_len):
        source, output = self.work / 'input.bin', self.work / 'output.bin'
        source.write_bytes(raw)
        output.unlink(missing_ok=True)
        run = subprocess.run([str(self.binary), str(source), str(output), str(expected_len)],
                             capture_output=True, text=True)
        self.assertIn(run.returncode, (0, 3), run.stderr)
        return (output.read_bytes() if output.exists() else None,
                json.loads(run.stdout), run.returncode)

    def check_vector(self, compressed, expected, consumed=None, clipped=0):
        actual, stats, rc = self.decode(compressed, len(expected))
        self.assertEqual(rc, 0)
        self.assertEqual(actual, expected)
        self.assertEqual(stats['produced'], len(expected))
        self.assertEqual(stats['clipped_final_token'], clipped)
        if consumed is not None:
            self.assertEqual(stats['consumed'], consumed)
        return stats

    def test_literal(self):
        self.check_vector(b'\xffABC', b'ABC', consumed=4)

    def test_initial_zero_ring(self):
        self.check_vector(b'\x00\x00\x00', bytes(3), consumed=3)

    def test_self_overlap(self):
        self.check_vector(b'\x01A\xee\xff', b'A' * 19, consumed=4)

    def test_ring_wrap_and_overlap(self):
        compressed = b'\xffABCDEFGH\xffIJKLMNOP\x03QR\xfe\xf3'
        self.check_vector(compressed, b'ABCDEFGHIJKLMNOPQRQRQRQR', consumed=23)

    def test_zero_flags_are_data_not_end_marker(self):
        self.check_vector(bytes(17), bytes(24), consumed=17)

    def test_empty_output_bound(self):
        self.check_vector(b'', b'', consumed=0)

    def test_output_bound_stops_before_unused_flag_bits(self):
        self.check_vector(b'\xffA', b'A', consumed=2)

    def test_clipped_match_is_explicit(self):
        self.check_vector(b'\x01A\xee\xff', b'AAA', consumed=4, clipped=16)

    def test_truncated_inputs(self):
        for raw, expected_len in [(b'', 1), (b'\xff', 1), (b'\x00\xee', 3),
                                  (b'\x01A', 2), (bytes(17), 25)]:
            with self.subTest(raw=raw.hex(), expected_len=expected_len):
                result, stats, rc = self.decode(raw, expected_len)
                self.assertEqual(rc, 3)
                self.assertIsNone(result)
                self.assertEqual(stats['status'], 'truncated_input')
                self.assertLess(stats['produced'], expected_len)

    def test_corruption_need_not_be_detectable(self):
        # LZSS has no inherent checksum: this bit flip is another valid literal.
        stats = self.check_vector(b'\xffB', b'B', consumed=2)
        self.assertEqual(stats['status'], 'output_bound_reached')

    @unittest.skipUnless((FIXTURE / 'firmware.bin.0.00004096').exists(),
                         'factory fixture not available')
    def test_factory_exact_section_lengths(self):
        secinfo = (FIXTURE / 'firmware.bin.0.00004096').read_bytes()
        report = {'status': 'independent_software_model_only', 'compiler': self.compiler,
                  'c_source_sha256': hashlib.sha256(C_SOURCE.read_bytes()).hexdigest(),
                  'additional_cflags': shlex.split(os.environ.get('CFLAGS', '')),
                  'secinfo_sha256': hashlib.sha256(secinfo).hexdigest(), 'sections': []}
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        for name, filename in [('text', 'firmware.bin.0.00008192'),
                               ('rodata', 'firmware.bin.0.03127296'),
                               ('data', 'firmware.bin.0.07251968')]:
            with self.subTest(section=name):
                unpacked = section_record(secinfo, '.' + name)
                packed = section_record(secinfo, '.ROM.' + name)
                source = (FIXTURE / filename).read_bytes()
                compressed = source[:packed['size']]
                actual, stats, rc = self.decode(compressed, unpacked['size'])
                self.assertEqual(rc, 0)
                self.assertEqual(len(actual), unpacked['size'])
                alternative_path = AUDIT / f'repack_original_{name}_sequential.decompressed'
                alternative = alternative_path.read_bytes() if alternative_path.exists() else None
                saved = (FIXTURE / (filename + '.decompressed')).read_bytes()
                entry = {'section': name, 'output_descriptor': unpacked,
                         'compressed_descriptor': packed, 'source_slot_size': len(source),
                         'source_sha256': hashlib.sha256(source).hexdigest(),
                         'bounded_source_sha256': hashlib.sha256(compressed).hexdigest(),
                         'output_sha256': hashlib.sha256(actual).hexdigest(), 'stats': stats,
                         'unconsumed_bounded_source_hex': compressed[stats['consumed']:].hex(),
                         'saved_dump_size': len(saved),
                         'saved_dump_different_common_bytes': sum(a != b for a, b in zip(actual, saved)),
                         'alternative_size': len(alternative) if alternative is not None else None,
                         'alternative_prefix_equal': actual == alternative[:len(actual)] if alternative is not None else None}
                if alternative is not None:
                    self.assertEqual(actual, alternative[:len(actual)])
                (EVIDENCE / f'factory_{name}_c.decompressed').write_bytes(actual)
                report['sections'].append(entry)
        (EVIDENCE / 'factory_crosscheck.json').write_text(json.dumps(report, indent=2) + '\n')


    @unittest.skipUnless((FIXTURE / 'firmware.bin.0.00004096').exists(),
                         'factory fixture not available')
    def test_factory_structural_discriminators(self):
        secinfo = (FIXTURE / 'firmware.bin.0.00004096').read_bytes()
        report = {'note': 'Format invariants favor one software model; no hardware ground truth.',
                  'riff_spec': 'https://learn.microsoft.com/en-us/windows/win32/xaudio2/resource-interchange-file-format--riff-',
                  'pcm_spec': 'https://learn.microsoft.com/en-us/windows/win32/api/mmeapi/ns-mmeapi-waveformatex',
                  'identity_tables': []}
        for name, filename, identity_offset in [('rodata', 'firmware.bin.0.03127296', 0xebe2a),
                                                 ('data', 'firmware.bin.0.07251968', 0x2d592)]:
            packed = section_record(secinfo, '.ROM.' + name)
            unpacked = section_record(secinfo, '.' + name)
            actual, stats, rc = self.decode((FIXTURE / filename).read_bytes()[:packed['size']], unpacked['size'])
            self.assertEqual(rc, 0)
            old = (FIXTURE / (filename + '.decompressed')).read_bytes()
            identity = bytes(range(256))
            old_table = old[identity_offset:identity_offset + 256]
            self.assertEqual(actual[identity_offset:identity_offset + 256], identity)
            self.assertNotEqual(old_table, identity)
            report['identity_tables'].append({'section': name, 'offset': identity_offset,
                                             'c_model_identity': True,
                                             'saved_dump_identity': old_table == identity,
                                             'saved_dump_different_entries': sum(a != b for a, b in zip(old_table, identity)),
                                             'saved_dump_prefix_hex': old_table[:32].hex()})
            if name == 'rodata':
                c_wave, old_wave = riff_invariants(actual, 0x19eca8), riff_invariants(old, 0x19eca8)
                self.assertTrue(c_wave['bounds_valid'])
                self.assertTrue(c_wave['pcm_consistent'])
                self.assertFalse(old_wave['bounds_valid'])
                report['riff_c_model'] = c_wave
                report['riff_saved_dump'] = old_wave
                # Extracted resource is data only. It is never played or executed.
                EVIDENCE.mkdir(parents=True, exist_ok=True)
                (EVIDENCE / 'embedded_wave_c_model.wav').write_bytes(actual[0x19eca8:c_wave['declared_end']])
        text_source = (FIXTURE / 'firmware.bin.0.00008192').read_bytes()
        packed = section_record(secinfo, '.ROM.text')
        unpacked = section_record(secinfo, '.text')
        actual, stats, rc = self.decode(text_source[:packed['size']], unpacked['size'])
        self.assertEqual(rc, 0)
        saved = (FIXTURE / 'firmware.bin.0.00008192.decompressed').read_bytes()
        expected_stores = bytes.fromhex('f053a0e8') * 8
        self.assertEqual(actual[0xcc:0xec], expected_stores)
        self.assertNotEqual(saved[0xcc:0xec], expected_stores)
        self.assertEqual(actual[0xec:0xf4], bytes.fromhex('012c52e2f5ffff2a'))
        report['zero_fill_loop'] = {'block_vma': '0x20cc', 'block_end_vma': '0x20ec',
                                    'c_model_block_hex': actual[0xcc:0xec].hex(),
                                    'saved_dump_block_hex': saved[0xcc:0xec].hex(),
                                    'tail_hex': actual[0xec:0xf4].hex(),
                                    'interpretation': '8 STM r0!,{r4-r9,r12,lr} x 32 bytes = 256 bytes; SUBS r2,r2,#256; BHS 0x20cc. Stored registers are zeroed at 0x20a8..0x20c4.'}
        (EVIDENCE / 'structural_crosscheck.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    unittest.main()
