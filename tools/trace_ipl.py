#!/usr/bin/env python3
"""Read-only, deterministic inspection of the original YI M1 IPL boot contract.

Inputs are never changed. Output is descriptive evidence, not an executable
firmware or a claim to simulate the SoC decompressor. Requires capstone.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FACTORY = ROOT / "agent-tasks/work/unpack_original"
EXPECTED_IPL_SHA256 = "3513946d8068f6a03706bc5ec142fe45122773b2163ef688806afa7e03012dc4"
EXPECTED_SECTION0_SHA256 = "2648b84f575cfc8a9669d35182e5f0e822f64d017d1ff0e22533adf1d74b2692"
LOAD_FILE_OFFSET = 0x4000
LOAD_VMA = 0x23000000
# End is a bound from the first-stage read, not a discovered ELF section.
LOAD_END_OFFSET = 0x11800


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def word(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ValueError(f"word outside input: {offset:#x}")
    return struct.unpack_from("<I", data, offset)[0]


def runtime_to_raw(address: int) -> int | None:
    """Only the statically evidenced first-stage main-IPL mapping."""
    if LOAD_VMA <= address < LOAD_VMA + LOAD_END_OFFSET - LOAD_FILE_OFFSET:
        return LOAD_FILE_OFFSET + address - LOAD_VMA
    return None


def cstring(data: bytes, offset: int, maximum: int = 512) -> str:
    if not 0 <= offset < len(data):
        raise ValueError(f"string pointer outside input: {offset:#x}")
    tail = data[offset:offset + maximum]
    if b"\0" not in tail:
        raise ValueError(f"unterminated string at {offset:#x}")
    return tail.split(b"\0", 1)[0].decode("ascii", errors="strict")


def parse_secinfo(data: bytes, head: int = 0x1000) -> list[dict]:
    result, visited = [], set()
    current = head
    while current:
        if current in visited:
            raise ValueError(f"section-info cycle at {current:#x}")
        visited.add(current)
        if len(visited) > 256:
            raise ValueError("section-info node budget exceeded")
        fields = struct.unpack_from("<6I", data, current)
        nxt, name_pointer, address, length, flags, target_pointer = fields
        result.append({
            "record_section0_offset": current,
            "record_bytes_hex": data[current:current + 24].hex(),
            "next_pointer": nxt,
            "name_pointer": name_pointer,
            "name": cstring(data, name_pointer),
            "address": address,
            "length": length,
            "flags": flags,
            "target_record_pointer": target_pointer,
        })
        current = nxt
    records = {r["record_section0_offset"]: r for r in result}
    for item in result:
        target = records.get(item["target_record_pointer"])
        item["target_name"] = target["name"] if target else None
    return result


def normalize_target(address: int) -> int:
    """Exact arithmetic in IPL raw 0x799c, not a physical alias assertion."""
    return address if address & 0xF0000000 else (0x40000000 + address) & 0xFFFFFFFF


def transfer_contract(records: list[dict]) -> list[dict]:
    by_name = {r["name"]: r for r in records}
    by_offset = {r["record_section0_offset"]: r for r in records}
    reference = by_name[".ROM.vector"]["address"]
    result = []
    for item in records:
        target = by_offset.get(item["target_record_pointer"])
        if not item["name"].startswith(".ROM.") or target is None:
            continue
        length = item["length"]
        count = ((length + 511) & 0xFFFFFFFF) >> 9
        address_delta = (item["address"] - reference) & 0xFFFFFFFF
        transfer = "skip_zero_blocks" if count == 0 else (
            "direct_read" if item["flags"] & 0x30 or length == target["length"]
            else "hardware_engine")
        normalized = normalize_target(target["address"])
        result.append({
            "name": item["name"],
            "rom_address": item["address"],
            "section0_offset_from_ROM_vector": address_delta,
            "source_length": length,
            "source_512B_blocks_ceiling": count,
            "logical_padded_read_bytes": count * 512,
            "first_callback_block_count": min(count, 4) if transfer == "hardware_engine" else count,
            "second_callback_block_count": ((length - 0x381) & 0xFFFFFFFF) >> 9 if transfer == "hardware_engine" and length > 2048 else 0,
            "actual_callback_read_bytes": ((4 + (((length - 0x381) & 0xFFFFFFFF) >> 9)) * 512 if length > 2048 else count * 512) if transfer == "hardware_engine" else count * 512,
            "second_count_literal_0x381": 0x381 if transfer == "hardware_engine" and length > 2048 else None,
            "sector_delta_from_partition_base": (address_delta + 511) >> 9,
            "target_name": target["name"],
            "target_vma": target["address"],
            "normalized_engine_target": normalized,
            "target_length": target["length"],
            "path_from_79c0": transfer,
            "engine_mode_r0_if_hardware": (8 | (0x20 if length <= 2048 else 0)) if transfer == "hardware_engine" else None,
            "engine_input_if_hardware": 0x43000000 if transfer == "hardware_engine" else None,
            "engine_length_r3_if_hardware": target["length"] if transfer == "hardware_engine" else None,
            "engine_output_low_halfword": ((normalized - 0x40000000) >> 3) & 0xFFFF if transfer == "hardware_engine" else None,
            "engine_output_high_halfword": ((normalized - 0x40000000) >> 19) & 0xFFFF if transfer == "hardware_engine" else None,
        })
    return result


# Selected intervals contain data pools too. Each disassembly line is a static
# decoding; branch targets and literal evidence are not claims of execution.
WINDOWS = [
    ("boot_arm", 0x00, 0x278, "arm", 0),
    ("boot_nand_thumb", 0x526, 0x6F2, "thumb", 0),
    ("main_entry", 0x4408, 0x4560, "arm", LOAD_VMA - LOAD_FILE_OFFSET),
    ("section_getters_and_pointer_translation", 0x4BC8, 0x4D58, "arm", LOAD_VMA - LOAD_FILE_OFFSET),
    ("partition_lookup", 0x6740, 0x683C, "arm", LOAD_VMA - LOAD_FILE_OFFSET),
    ("section_lookup_and_alias", 0x793C, 0x79C0, "arm", LOAD_VMA - LOAD_FILE_OFFSET),
    ("section_transfer", 0x79C0, 0x7B64, "arm", LOAD_VMA - LOAD_FILE_OFFSET),
    ("section_walk", 0x7C48, 0x7EA8, "arm", LOAD_VMA - LOAD_FILE_OFFSET),
    ("loader_literals", 0x824C, 0x82BC, "arm", LOAD_VMA - LOAD_FILE_OFFSET),
    ("engine_init_start_wait", 0x10714, 0x10968, "arm", LOAD_VMA - LOAD_FILE_OFFSET),
]


def disassemble_windows(ipl: bytes, output: Path) -> tuple[list[dict], list[dict]]:
    import capstone
    literals, calls = [], []
    text = ["Static decode only. raw_offset and runtime_VMA are separate columns.\n"]
    for name, start, end, mode, bias in WINDOWS:
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB if mode == "thumb" else capstone.CS_MODE_ARM)
        md.detail = True
        md.skipdata = True
        text.append(f"\n[{name}] raw={start:#x}..{end:#x}, mode={mode}, VMA_bias={bias:#x}\n")
        for ins in md.disasm(ipl[start:end], start + bias):
            raw = ins.address - bias
            suffix = ""
            if ins.id:
                from capstone.arm import ARM_OP_MEM, ARM_REG_PC, ARM_OP_IMM
                for op in ins.operands:
                    if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and not op.mem.index:
                        pc = ((ins.address + 4) & ~3) if mode == "thumb" else ins.address + 8
                        literal_vma = (pc + op.mem.disp) & 0xFFFFFFFF
                        literal_raw = literal_vma - bias
                        if 0 <= literal_raw <= len(ipl) - 4:
                            value = word(ipl, literal_raw)
                            record = {"instruction_raw_offset": raw, "instruction_VMA": ins.address,
                                      "literal_raw_offset": literal_raw, "literal_VMA": literal_vma,
                                      "literal_u32": value}
                            mapped = runtime_to_raw(value & ~1)
                            if mapped is not None:
                                record["pointer_raw_offset"] = mapped
                                try:
                                    record["pointer_ascii_candidate"] = cstring(ipl, mapped, 256)
                                except (ValueError, UnicodeDecodeError):
                                    pass
                            literals.append(record)
                            suffix = f" ; [raw {literal_raw:#x}]={value:#010x}"
                if ins.mnemonic in ("bl", "blx") and ins.operands and ins.operands[0].type == ARM_OP_IMM:
                    calls.append({"caller_raw_offset": raw, "caller_VMA": ins.address,
                                  "target_VMA": ins.operands[0].imm & 0xFFFFFFFF, "kind": ins.mnemonic})
            text.append(f"{raw:08x} {ins.address:08x} {ins.bytes.hex():<10} {ins.mnemonic:8} {ins.op_str}{suffix}\n")
    (output / "annotated_disassembly.txt").write_text("".join(text))
    return literals, calls


def bounded_fingerprint_search(ipl: bytes, section0: bytes) -> dict:
    """Search observations, explicitly insufficient to prove decoder absence."""
    import capstone
    observed = []
    for name, blob, start, end in [("IPL_boot_copy0", ipl, 0, 0x1000),
                                    ("IPL_main_loaded", ipl, LOAD_FILE_OFFSET, LOAD_END_OFFSET),
                                    ("section0_uncompressed_prefix", section0, 0, 0x2000)]:
        for constant in [0xFEE, 0xFFF, 0x1000, 0x0F]:
            needle = struct.pack("<I", constant)
            positions = [p for p in range(start, end - 3, 4) if blob[p:p + 4] == needle]
            observed.append({"region": name, "u32_constant": constant, "aligned_literal_offsets": positions})
    # Actual entry/transfer chains were followed manually; broad ARM/Thumb
    # numerical instruction matches below are candidates, never function proofs.
    candidates = []
    for mode_name, step, mode in [("arm", 4, capstone.CS_MODE_ARM), ("thumb", 2, capstone.CS_MODE_THUMB)]:
        md = capstone.Cs(capstone.CS_ARCH_ARM, mode)
        for offset in range(LOAD_FILE_OFFSET, LOAD_END_OFFSET - 3, step):
            ins = next(iter(md.disasm(ipl[offset:offset + 4], offset)), None)
            if ins and ins.mnemonic in ("and", "ands", "tst", "mov", "movs", "cmp") and any(x in ins.op_str for x in ("#0xfee", "#0xfff", "#0xf", "#0x12")):
                candidates.append({"raw_offset": offset, "mode_candidate": mode_name,
                                   "bytes": ins.bytes.hex(), "instruction": ins.mnemonic + " " + ins.op_str})
    return {"scope": "IPL first boot copy and main region loaded by stub; section0 first 8192 bytes",
            "literal_fingerprints": observed, "instruction_candidates_unvalidated": candidates,
            "conclusion": "No alternative software LZSS decoder identified in followed loader chains. Bounded searches do not prove absence."}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ipl", type=Path, default=FACTORY / "firmware.bin.2.IPL")
    parser.add_argument("--section0", type=Path, default=FACTORY / "firmware.bin.0")
    parser.add_argument("--output", type=Path, default=ROOT / "open-firmware/evidence/ipl")
    args = parser.parse_args()
    ipl, section0 = args.ipl.read_bytes(), args.section0.read_bytes()
    if sha(ipl) != EXPECTED_IPL_SHA256 or sha(section0) != EXPECTED_SECTION0_SHA256:
        raise SystemExit("Input identity differs from audited factory v3.2-int; refused fixed offsets.")
    args.output.mkdir(parents=True, exist_ok=True)
    import capstone
    records = parse_secinfo(section0)
    literals, calls = disassemble_windows(ipl, args.output)
    first_stage = {
        "first_stage_entry_from_vector": word(ipl, 0x20),
        "four_identical_4096B_boot_copies": [ipl[:4096] == ipl[p:p + 4096] for p in (0x1000, 0x2000, 0x3000)],
        "raw_literal_0x74": word(ipl, 0x74),
        "read_r0_start_2048B_page": 8,
        "read_r1_2048B_page_count": word(ipl, 0x74) >> 11,
        "read_r2_destination": word(ipl, 0x78),
        "main_entry_literal": word(ipl, 0x80),
        "main_entry_raw_offset": runtime_to_raw(word(ipl, 0x80)),
        "raw_start": LOAD_FILE_OFFSET, "raw_end_exclusive": LOAD_END_OFFSET,
        "runtime_start": LOAD_VMA, "runtime_end_exclusive": LOAD_VMA + LOAD_END_OFFSET - LOAD_FILE_OFFSET,
        "main_VMA_formula": "0x23000000 + raw_offset - 0x4000",
        "NAND_512B_subunit_conversion_evidence": "raw Thumb 0x6c8 and 0x6ca shift page_count and page_start by 2 before call 0x3ea",
    }
    result = {"schema_version": 1, "scope": "Static original-byte IPL boot contract; no target execution",
              "tool_capstone_version": capstone.__version__,
              "inputs": {"ipl": {"path": str(args.ipl.resolve()), "bytes": len(ipl), "sha256": sha(ipl)},
                         "section0": {"path": str(args.section0.resolve()), "bytes": len(section0), "sha256": sha(section0)}},
              "first_stage": first_stage,
              "section_records": records,
              "transfer_contract": transfer_contract(records),
              "resolved_literals": literals,
              "direct_calls_in_selected_windows": calls,
              "limitations": ["MMIO semantics are not established by ARM disassembly.",
                              "No hardware RAM dump, BootROM dump or SoC register datasheet supplied.",
                              "No on-device testing; no memory, SD or NAND writes.",
                              "Broad instruction candidates include data and wrong-mode decodes."]}
    (args.output / "contract.json").write_text(json.dumps(result, indent=2) + "\n")
    (args.output / "decoder_search.json").write_text(json.dumps(bounded_fingerprint_search(ipl, section0), indent=2) + "\n")
    print(f"Verified IPL SHA256 {sha(ipl)}")
    print(f"Main mapping raw 0x4000..0x11800 -> VMA 0x23000000..0x2300d800; entry raw 0x4408 / VMA 0x23000408")
    print(f"Parsed {len(records)} linked section records; wrote {args.output.resolve()}")


if __name__ == "__main__":
    main()
