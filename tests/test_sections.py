"""Independent format checks, corruption rejection, and optional local provenance.

No fixture is flashed or executed. Factory artifacts stay outside open-firmware.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from m1fw.container import ContainerError, parse_container, read_container_input
from m1fw.sections import SectionTableError, parse_ptbl, parse_secinfo, secinfo_metadata

ROOT = Path(__file__).resolve().parents[2]
FACTORY = ROOT / "research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin"
FACTORY_ZIP = ROOT / "research/YI-M1-firmware-3.2-int.zip"


def envelope(body: bytes, *, name: str | None = None, following=(), dvr=True) -> bytes:
    raw = (f"{name+' ' if name else ''}LENGTH={len(body)} C59Y1 VER=M1INT "
           f"{'DVR=Ver1.42 ' if dvr else ''}SUM={sum(body)}" +
           (" " + " ".join(following) if following else "") + "\r\n").encode()
    return raw.ljust(256, b" ") + body


def section_fixture() -> bytes:
    # Different name lengths force different record sizes. Runtime first; load next.
    names = (b".example_runtime\0", b".ROM.example_runtime\0")
    size_a = 24 + ((len(names[0])+3)//4)*4
    size_b = 24 + ((len(names[1])+3)//4)*4
    a = struct.pack("<6I", 0x1000+size_a, 0x1018, 0x2000, 12345, 0x21, 0)
    a += names[0].ljust(size_a-24, b"\0")
    b = struct.pack("<6I", 0, 0x1000+size_a+24, 0x10002000, 987, 1, 0x1000)
    return a + b + names[1].ljust(size_b-24, b"\0")


def partition_fixture() -> bytes:
    return (struct.pack("<4sII", b"@PEI", 1, 2) +
            struct.pack("<6I", 0x10000102, 0, 0, 0, 0x7600, 0x1000) +
            struct.pack("<6I", 0x10000103, 0, 0, 0, 0x8600, 0x1000))


class ContainerTests(unittest.TestCase):
    def test_multiple_sections_with_optional_ptbl_dvr(self):
        raw = envelope(b"main", following=("PTBL",)) + envelope(b"table", name="PTBL", dvr=False)
        parsed = parse_container(raw)
        self.assertEqual([item.section_id for item in parsed], [None, "PTBL"])
        self.assertEqual(parsed[1].body_offset, 516)
        self.assertEqual(parsed[1].dvr, None)
        self.assertNotIn("body", parsed[0].to_dict())

    def test_checksum_rejects_one_bit_payload_change(self):
        raw = bytearray(envelope(b"actual bytes")); raw[-1] ^= 1
        with self.assertRaisesRegex(ContainerError, "SUM mismatch"):
            parse_container(bytes(raw))
        self.assertFalse(parse_container(bytes(raw), verify_sum=False)[0].to_dict()["sum_valid"])

    def test_every_truncation_near_header_and_body_is_rejected(self):
        raw = envelope(bytes(range(32)))
        for length in (0, 1, 127, 255, 256, 257, len(raw)-1):
            with self.subTest(length=length), self.assertRaises(ContainerError):
                parse_container(raw[:length])

    def test_invalid_headers_and_duplicate_keys(self):
        valid = envelope(b"a")
        for header in (b"LENGTH=-1 C59Y1 VER=M1INT SUM=97", b"LENGTH=1 C59Y1 VER=M1INT SUM=97 SUM=97",
                       b"LENGTH=1 C59Y1 VER=M1INT SUM=97 X=2", b"LENGTH=1 C59Y1 VER=M1INT SUM=4294967296",
                       b"LENGTH=1 C59Y1 VER=M1INT SUM=97\x00", b"LENGTH=1 C59Y1\nVER=M1INT SUM=97"):
            with self.subTest(header=header), self.assertRaises(ContainerError):
                parse_container(header.ljust(256, b" ")+valid[256:])

    def test_trailing_garbage_and_section_order_rejected(self):
        with self.assertRaises(ContainerError):
            parse_container(envelope(b"a")+b"trailer")
        raw = envelope(b"a", following=("IPL",)) + envelope(b"b", name="PTBL")
        with self.assertRaisesRegex(ContainerError, "IDs differ"):
            parse_container(raw)

    def test_zip_selection_and_limits(self):
        raw = envelope(b"abc")
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder)/"example.zip"
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as output:
                output.writestr("nested/firmware.bin", raw)
            self.assertEqual(read_container_input(archive), raw)
            with self.assertRaises(ContainerError):
                read_container_input(archive, max_bytes=len(raw)-1)
            with zipfile.ZipFile(archive, "a") as output:
                output.writestr("other/firmware.bin", raw)
            with self.assertRaisesRegex(ContainerError, "ambiguous"):
                read_container_input(archive)
            self.assertEqual(read_container_input(archive, zip_member="nested/firmware.bin"), raw)


class SecinfoTests(unittest.TestCase):
    def test_variable_width_records_and_related_load_mapping(self):
        raw = section_fixture(); records = parse_secinfo(raw, file_offset=0x1100)
        self.assertEqual(len(records), 2)
        self.assertNotEqual(records[0].record_size, records[1].record_size)
        self.assertEqual(records[0].record_offset, 0x1100)
        self.assertEqual(records[0].vma, 0x2000)
        self.assertEqual(records[0].lma, 0x10002000)
        self.assertEqual(records[0].length, 12345)
        self.assertEqual(records[0].load_length, 987)
        self.assertEqual(records[1].vma, 0x2000)
        self.assertEqual(records[1].address, 0x10002000)

    def test_truncated_fixed_record_and_name(self):
        for raw in (section_fixture()[:20], section_fixture()[:-5]):
            with self.assertRaises(SectionTableError):
                parse_secinfo(raw)

    def test_pointer_cycles_out_of_bounds_and_name_escape(self):
        source = section_fixture()
        mutations = ((0, 0x1000), (0, 0xFFFFFFFC), (4, 0xFFFF0000), (4, 0x1004))
        for offset, word in mutations:
            raw = bytearray(source); struct.pack_into("<I", raw, offset, word)
            with self.subTest(offset=offset, word=word), self.assertRaises(SectionTableError):
                parse_secinfo(bytes(raw))

    def test_invalid_related_pointer_and_memory_wrap(self):
        source = section_fixture()
        for offset, word in ((20, 0x1004), (8, 0xFFFFFFF0)):
            raw = bytearray(source); struct.pack_into("<I", raw, offset, word)
            with self.subTest(offset=offset), self.assertRaises(SectionTableError):
                parse_secinfo(bytes(raw))

    def test_related_pointer_cycle_is_rejected(self):
        raw = bytearray(section_fixture())
        second_address = struct.unpack_from("<I", raw, 0)[0]
        struct.pack_into("<I", raw, 20, second_address)
        with self.assertRaisesRegex(SectionTableError, "cyclic"):
            parse_secinfo(bytes(raw))

    def test_name_must_be_terminated_ascii(self):
        raw = bytearray(section_fixture()); raw[24] = 0xFF
        with self.assertRaises(SectionTableError):
            parse_secinfo(bytes(raw))


class PartitionTests(unittest.TestCase):
    def test_count_and_exact_24_byte_stride(self):
        table = parse_ptbl(partition_fixture(), file_offset=0xB28A00)
        self.assertEqual(table.declared_count, 2)
        self.assertEqual(table.records[0].record_offset, 0xB28A0C)
        self.assertEqual(table.records[1].record_offset, 0xB28A24)
        self.assertEqual(table.records[1].partition_id, 0x10000103)
        self.assertEqual(table.records[1].start_unit, 0x8600)
        self.assertIsNone(table.to_dict()["unit_bytes"])

    def test_bad_magic_version_count_and_padding(self):
        source = partition_fixture()
        fixtures = [b"bad", b"xxxx"+source[4:], source[:4]+struct.pack("<I", 2)+source[8:],
                    source[:8]+struct.pack("<I", 0xFFFFFFFF)+source[12:], source[:-1], source+b"\1"]
        for raw in fixtures:
            with self.subTest(raw=raw[:12]), self.assertRaises(SectionTableError):
                parse_ptbl(raw)

    def test_duplicate_id_and_wrap(self):
        for offset, word in ((36, 0x10000102), (28, 0xFFFFFFFF)):
            raw = bytearray(partition_fixture()); struct.pack_into("<I", raw, offset, word)
            with self.subTest(offset=offset), self.assertRaises(SectionTableError):
                parse_ptbl(bytes(raw))


@unittest.skipUnless(FACTORY.is_file(), "local factory artifact unavailable; not distributed")
class FactoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = FACTORY.read_bytes()
        cls.parts = parse_container(cls.data)

    def test_factory_identity_and_envelopes(self):
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), "360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2")
        self.assertEqual([part.header_offset for part in self.parts], [0, 0x707900, 0xB08800, 0xB28900])
        self.assertEqual([part.declared_length for part in self.parts], [7370752, 4197888, 131072, 4096])
        self.assertTrue(all(part.to_dict()["sum_valid"] for part in self.parts))

    def test_factory_linked_lengths_not_tail_heuristics(self):
        data = self.parts[0].body[0x1000:0x2000]
        records = parse_secinfo(data, file_offset=0x1100)
        by_name = {record.name: record for record in records}
        self.assertEqual(len(records), 55)
        self.assertEqual(by_name[".text"].declared_length, 4445304)
        self.assertEqual(by_name[".rodata"].declared_length, 5703196)
        self.assertEqual(by_name[".data"].declared_length, 339536)
        self.assertEqual(by_name[".text"].load_length, 3117328)
        self.assertEqual(by_name[".text"].record_offset, 0x11F4)
        self.assertEqual(by_name[".ROM.text"].related_record_address, 0x10F4)
        self.assertEqual(by_name[".rodata"].load_address, 0x102FB800)
        meta = secinfo_metadata(data, records, file_offset=0x1100)
        self.assertEqual(meta["declared_table_length"], 0x7A4)
        self.assertEqual(meta["trailer_hex"], "6510759a")

    def test_factory_missing_declared_trailer_is_truncation(self):
        data = self.parts[0].body[0x1000:0x17A0]
        with self.assertRaisesRegex(SectionTableError, "self-declared extent"):
            parse_secinfo(data)

    def test_factory_partition_offsets_and_ids(self):
        table = parse_ptbl(self.parts[3].body)
        self.assertEqual(table.declared_count, 13)
        by_id = {record.partition_id: record for record in table.records}
        self.assertEqual(by_id[0x10000102].record_offset, 0x6C)
        self.assertEqual(by_id[0x10000102].start_unit, 0x7600)
        self.assertEqual(by_id[0x10000103].record_offset, 0x84)
        self.assertEqual(by_id[0x10000103].start_unit, 0x8600)

    @unittest.skipUnless(FACTORY_ZIP.is_file(), "local factory ZIP unavailable")
    def test_zip_matches_binary_byte_for_byte(self):
        self.assertEqual(read_container_input(FACTORY_ZIP), self.data)


if __name__ == "__main__":
    unittest.main()
