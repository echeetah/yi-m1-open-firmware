#!/usr/bin/env python3
"""Read-only startup contract from the exact sequential-model factory .text.

The derived decoder model is not hardware-verified. No instructions are executed.
Requires capstone; raw source identity and linked .secinfo are checked separately.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import struct
from pathlib import Path
import trace_ipl

ROOT = Path(__file__).resolve().parents[2]
BASE = 0x2000
EXPECTED_TEXT = "d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65"
EXPECTED_OLD = "b1502556805e122dd2de12657ff6c272f0e61d52c214946ee1c883de18693516"
WINDOWS = [(0x2000, 0x2164, "reset_and_zero"), (0x2420, 0x24C8, "region_setup"),
           (0x24C8, 0x25B4, "TCM_init"), (0x270C, 0x2838, "copy_fill_and_initial_regions"),
           (0x2BF0, 0x2C50, "cache_maintenance"), (0x52F0, 0x53B0, "kernel_entry_and_irq_mask")]


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def u32(data: bytes, vma: int) -> int:
    return struct.unpack_from("<I", data, vma - BASE)[0]


def tcm_length_model(size_code: int) -> int | None:
    """Observed startup arithmetic, restricted to normal advertised size codes."""
    return (1 << (size_code - 3)) << 12 if 3 <= size_code <= 11 else None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--text", type=Path, default=ROOT / "open-firmware/derived/factory-sequential/text.decompressed")
    parser.add_argument("--old-text", type=Path, default=ROOT / "agent-tasks/work/unpack_original/firmware.bin.0.00008192.decompressed")
    parser.add_argument("--section0", type=Path, default=ROOT / "agent-tasks/work/unpack_original/firmware.bin.0")
    parser.add_argument("--output", type=Path, default=ROOT / "open-firmware/evidence/startup")
    args = parser.parse_args()
    data, old, section0 = args.text.read_bytes(), args.old_text.read_bytes(), args.section0.read_bytes()
    if sha(data) != EXPECTED_TEXT or sha(old) != EXPECTED_OLD or sha(section0) != trace_ipl.EXPECTED_SECTION0_SHA256:
        raise SystemExit("Source/model identity differs; fixed-offset trace refused")
    records = trace_ipl.parse_secinfo(section0)
    by_name = {r["name"]: r for r in records}
    if len(data) != by_name[".text"]["length"]:
        raise SystemExit("Derived .text length disagrees with raw .secinfo")
    args.output.mkdir(parents=True, exist_ok=True)
    import capstone
    from capstone.arm import ARM_OP_MEM, ARM_OP_IMM, ARM_REG_PC
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    md.skipdata = True
    literals, calls, cp15, changes, stats = [], [], [], [], []
    lines = ["Static model disassembly. .text offset=VMA-0x2000. Literal pools are data, not execution.\n"]
    for start, end, name in WINDOWS:
        lines.append(f"\n[{name}] VMA {start:#x}..{end:#x}\n")
        differences = sum(x != y for x, y in zip(old[start - BASE:end - BASE], data[start - BASE:end - BASE]))
        stats.append({"name": name, "VMA_start": start, "VMA_end_exclusive": end, "old_vs_model_differing_bytes": differences})
        for ins in md.disasm(data[start - BASE:end - BASE], start):
            suffix = ""
            if ins.id:
                for operand in ins.operands:
                    if operand.type == ARM_OP_MEM and operand.mem.base == ARM_REG_PC and not operand.mem.index:
                        at = ins.address + 8 + operand.mem.disp
                        if BASE <= at <= BASE + len(data) - 4:
                            value = u32(data, at)
                            literals.append({"instruction_VMA": ins.address, "literal_VMA": at, "literal_word": value})
                            suffix += f" ; [{at:#x}]={value:#010x}"
                if ins.mnemonic in ("b", "bl", "blx") and ins.operands and ins.operands[0].type == ARM_OP_IMM:
                    calls.append({"instruction_VMA": ins.address, "kind": ins.mnemonic, "target_VMA": ins.operands[0].imm})
                if ins.mnemonic in ("mcr", "mrc") and "p15" in ins.op_str:
                    cp15.append({"VMA": ins.address, "bytes": ins.bytes.hex(), "instruction": ins.mnemonic + " " + ins.op_str})
            o = ins.address - BASE
            lines.append(f"{ins.address:08x} {o:08x} {ins.bytes.hex():<10} {ins.mnemonic:8} {ins.op_str}{suffix}\n")
            previous = old[o:o + ins.size]
            if previous != ins.bytes:
                old_ins = next(iter(md.disasm(previous, ins.address)), None)
                changes.append({"VMA": ins.address, "old_hex": previous.hex(), "model_hex": ins.bytes.hex(),
                                "old_instruction": old_ins.mnemonic + " " + old_ins.op_str if old_ins else "undecodable",
                                "model_instruction": ins.mnemonic + " " + ins.op_str})
    stacks = []
    for index, (mode, byte, secname) in enumerate([("FIQ",0xD1,".stack_fiq"),("IRQ",0xD2,".stack_irq"),
                                                ("SVC",0xD3,".stack_svc"),("ABT",0xD7,".stack_abt"),
                                                ("UND",0xDB,".stack_und"),("SYS",0xDF,".stack_sys")]):
        sp = u32(data, 0x2134 + index * 4)
        sec = by_name[secname]
        stacks.append({"mode": mode, "CPSR_control_byte": byte, "SP_literal": sp,
                       "section": secname, "section_start": sec["address"], "section_length": sec["length"],
                       "SP_matches_section_end": sp == sec["address"] + sec["length"]})
    descriptors = [0x3F, 0x37, 0x4000003B, 0x8000003B, 0xC000003B, 0x17, 0, 0]
    permissions = u32(data, 0x24C4)
    region_model = []
    for index, descriptor in enumerate(descriptors):
        enabled = bool(descriptor & 1)
        size_code = (descriptor >> 1) & 31
        size = 1 << (size_code + 1) if enabled and size_code >= 11 else None
        region_model.append({"index": index, "raw_descriptor_written": descriptor, "enabled_bit": enabled,
                             "PMSA_model_base": descriptor & 0xFFFFF000, "PMSA_model_length": size,
                             "AP_nibble_from_literal": (permissions >> (index * 4)) & 15,
                             "cacheability_bit_from_0x12": bool(0x12 & (1 << index)),
                             "bufferability_bit_from_0x12": bool(0x12 & (1 << index))})
    bss = by_name[".bss"]
    result = {"scope": "Static modeled startup; no camera or CPU execution", "capstone_version": capstone.__version__,
              "inputs": {"modeled_text": {"path": str(args.text.resolve()),"sha256":sha(data),"length":len(data),
                                           "decoder_model":"sequential-zero-ring-v1","hardware_equivalence":"not_verified"},
                         "old_dump": {"path":str(args.old_text.resolve()),"sha256":sha(old),"length":len(old)},
                         "raw_section0": {"path":str(args.section0.resolve()),"sha256":sha(section0)}},
              "reset_chain": ["0x2000 banked stacks", "0x24c8 TCM setup", "0x2420 protection regions",
                              "0x2038 first32B BSS probe", "0x20a0 conditional BSS clear", "0x2070 allocator-boundary globals", "0x5304 kernel entry"],
              "stacks": stacks,
              "bss": {"start_literal":u32(data,0x214C), "end_literal":u32(data,0x2150),
                       "length":u32(data,0x2150)-u32(data,0x214C), "secinfo_matches":u32(data,0x214C)==bss["address"] and u32(data,0x2150)==bss["address"]+bss["length"],
                       "probe_bytes":32,"skip_condition":"all eight probed u32 words OR to zero", "zero_function_VMA":0x20A0},
              "startup_global_stores": [{"source_literal":u32(data,0x2154),"destination_literal":u32(data,0x2158)},
                                        {"source_literal":u32(data,0x215C),"destination_literal":u32(data,0x2160)}],
              "tcms": {"CP15_size_register":"MRC p15,0,Rt,c0,c0,2", "ITCM_size_code_bits":[6,9],"DTCM_size_code_bits":[18,21],
                       "normal_code_length_model":{str(code):tcm_length_model(code) for code in range(3,12)},
                       "DTCM_write_start":0x28000000,"DTCM_content":"zero", "ITCM_read_start":0,"ITCM_write_start":0,
                       "ITCM_read_write_same_numeric_address":True,"actual_size_register":"not_observed",
                       "hardware_scope":"Interpretation assumes ARM946-like CP15 TCM load mode; CPU identity unknown"},
              "final_region_model":region_model,"AP_literal":permissions,
              "cp15_instruction_observations":cp15,"literal_observations":literals,"direct_branch_observations":calls,
              "old_vs_model_range_stats":stats,"old_vs_model_instruction_changes":changes,
              "limitations":["Sequential decoder is supported by internal consistency; hardware output not captured.",
                              "CP15 values read from hardware are unavailable; no fixed TCM/cache sizes inferred.",
                              "PMSA model is consistent with ARM946E-S TRM, not positive MIDR identification.",
                              "No firmware, SD or NAND programming and no camera execution."]}
    (args.output/"contract.json").write_text(json.dumps(result,indent=2)+"\n")
    (args.output/"annotated_disassembly.txt").write_text("".join(lines))
    print(f"Validated modeled .text {sha(data)}; raw secinfo length {len(data)}")
    print(f"All six stack tops match secinfo: {all(s['SP_matches_section_end'] for s in stacks)}")
    print(f"BSS matches raw secinfo: {result['bss']['secinfo_matches']}")
    print(f"Saved contract and {len(changes)} changed instruction/literal decodes to {args.output.resolve()}")


if __name__=="__main__":
    main()
