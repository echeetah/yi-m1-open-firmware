#!/usr/bin/env python3
"""Bounded static RTOS startup evidence, using explicitly selected decoded files.

Requires Capstone. Never emulates or runs target code, never opens MCP targets.
The linear constant-context pass lists task creation candidates, not execution.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, arm_const as A

ROOT = Path(__file__).resolve().parents[1]
RANGES = [
    ("main_entry_tail", 0x2070, 0x208C),
    ("initial_task_entry", 0x52F0, 0x5304),
    ("kernel_entry", 0x5304, 0x531C),
    ("pre_kernel_init", 0x5320, 0x5340),
    ("initial_task_late_init", 0x5340, 0x5360),
    ("initial_task_finish", 0x5360, 0x5384),
    ("interrupt_mask_helpers", 0x5384, 0x53AC),
    ("fatal_spin", 0x53AC, 0x53B0),
    ("platform_pre_init", 0x232C, 0x237C),
    ("create_main_application", 0x2388, 0x2410),
    ("kernel_object_initializer_dispatch", 0x198980, 0x198A68),
    ("initializer_indirect_call", 0x19896C, 0x198980),
    ("scheduler_indirect_jump", 0x198B50, 0x198B58),
    ("first_dispatch_and_context_switch", 0x4DF4, 0x4EC4),
    ("task_pool_init", 0x3894, 0x3940),
    ("task_saved_context_init", 0x3940, 0x39B0),
    ("task_ready_queue_insert", 0x39B0, 0x3A14),
    ("task_create_auto_id", 0x2EAC, 0x3008),
    ("task_start", 0x312C, 0x3224),
    ("stack_heap_allocate", 0x4478, 0x4514),
    ("kernel_heap_init", 0x4594, 0x463C),
    ("late_service_init_entry", 0x197804, 0x19780C),
    ("late_service_init_body", 0x197820, 0x1978A4),
    ("timer_init", 0x4074, 0x40F4),
    ("cpu_init", 0x50F8, 0x510C),
    ("main_application_entry", 0xDBAC, 0xDC98),
    ("application_init_stage", 0xDD54, 0xDDD8),
    ("application_object_setup", 0xDEB4, 0xDF98),
    ("subsystem_task_creation", 0x1412C, 0x145F0),
    ("task_create_external_stack_wrapper", 0x153AC, 0x153C0),
    ("task_id_store_helper", 0x350988, 0x350998),
    ("task_id_store_and_count_helper", 0x2F6F18, 0x2F6F28),
    ("task_packet_register_helper", 0xF67B0, 0xF67BC),
]
BASES = {"text": 0x2000, "rodata": 0x43F800, "data": 0xC09B0000}


def immediate(word: int) -> int:
    value = word & 255
    shift = ((word >> 8) & 15)*2
    return ((value >> shift) | (value << (32-shift))) & 0xFFFFFFFF if shift else value


class Image:
    def __init__(self, directory: Path):
        self.directory = directory
        self.blobs = {name: (directory/f"{name}.decompressed").read_bytes() for name in BASES}
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        self.md.detail = True
        self.identities = {name: {"path": str(directory/f"{name}.decompressed"),
                                  "base": BASES[name], "size": len(data),
                                  "sha256": hashlib.sha256(data).hexdigest()}
                           for name, data in self.blobs.items()}
        provenance = directory / "provenance.json"
        self.provenance = json.loads(provenance.read_text()) if provenance.is_file() else None
        if self.provenance:
            for section in self.provenance["sections"]:
                item = self.identities[section["name"].lstrip(".")]
                if item["size"] != section["output_length"] or item["sha256"] != section["output_sha256"]:
                    raise ValueError("selected decoded input does not match provenance")

    def location(self, address: int, length=1):
        for name, data in self.blobs.items():
            offset = address-BASES[name]
            if 0 <= offset and offset+length <= len(data):
                return name, offset
        raise ValueError(f"address outside supplied decoded regions: {address:#x} + {length}")

    def read(self, address: int, length: int) -> bytes:
        name, offset = self.location(address, length)
        return self.blobs[name][offset:offset+length]

    def u32(self, address: int) -> int:
        return struct.unpack("<I", self.read(address, 4))[0]

    def string(self, address: int, limit=80) -> str | None:
        try:
            name, offset = self.location(address)
            data = self.blobs[name][offset:offset+limit]
            end = data.find(b"\0")
            if end < 0 or not all(32 <= value < 127 for value in data[:end]):
                return None
            return data[:end].decode("ascii")
        except ValueError:
            return None

    def instructions(self, start: int, end: int):
        instructions = list(self.md.disasm(self.read(start, end-start), start))
        if sum(item.size for item in instructions) != end-start:
            raise ValueError(f"selected code range does not fully decode: {start:#x}..{end:#x}")
        return instructions

    def literal(self, ins):
        if ins.id == A.ARM_INS_LDR and len(ins.operands) == 2 and ins.operands[1].type == A.ARM_OP_MEM:
            mem = ins.operands[1].mem
            if mem.base == A.ARM_REG_PC and not mem.index:
                address = ins.address+8+mem.disp
                return address, self.u32(address)
        return None


def describe(image, ins):
    region, offset = image.location(ins.address, ins.size)
    item = {"vma": ins.address, "region": region, "decoded_file_offset": offset,
            "bytes": ins.bytes.hex(), "mnemonic": ins.mnemonic, "operands": ins.op_str,
            "condition_code": ins.cc}
    lit = image.literal(ins)
    if lit:
        address, value = lit
        source, file_offset = image.location(address, 4)
        item["literal"] = {"vma": address, "region": source, "decoded_file_offset": file_offset,
                           "bytes": image.read(address,4).hex(), "value": value}
    return item


def callbacks(image):
    result = []
    target = name_addr = literal_addr = None
    for ins in image.instructions(0x198980, 0x198A40):
        if ins.id == A.ARM_INS_LDR and ins.operands[0].reg == A.ARM_REG_R0:
            lit = image.literal(ins)
            if lit: literal_addr, target = lit
        if ins.id == A.ARM_INS_ADD and ins.operands[0].reg == A.ARM_REG_R1 and ins.operands[1].reg == A.ARM_REG_PC:
            name_addr = ins.address + 8 + immediate(struct.unpack("<I", ins.bytes)[0])
        if ins.id == A.ARM_INS_BL and ins.operands[0].imm == 0x19896C:
            result.append({"call_vma": ins.address, "target_vma": target,
                           "target_literal_vma": literal_addr, "name_vma": name_addr,
                           "name": image.string(name_addr), "kind": "resolved_indirect_initializer",
                           "argument_r0_at_call": target, "argument_r1_at_call": name_addr,
                           "note": "BLX r0 in helper; target address remains r0 on callback entry unless callee ignores it"})
    return result


def task_candidates(image):
    """Restricted linear constant contexts, NOT CFG path execution/simulation."""
    registers = {A.ARM_REG_SP: ("sp",0)}
    stack = {}
    instructions = image.instructions(0x1412C, 0x145F0)
    out = []
    for index, ins in enumerate(instructions):
        operands = ins.operands
        unconditional = ins.cc in (A.ARM_CC_AL, A.ARM_CC_INVALID)
        if ins.id == A.ARM_INS_MOV and unconditional:
            src = operands[1]
            registers[operands[0].reg] = src.imm if src.type == A.ARM_OP_IMM else registers.get(src.reg)
        elif ins.id == A.ARM_INS_LDR and unconditional:
            lit = image.literal(ins)
            registers[operands[0].reg] = lit[1] if lit else None
        elif ins.id == A.ARM_INS_ADD and unconditional:
            left = registers.get(operands[1].reg)
            amount = immediate(struct.unpack("<I", ins.bytes)[0]) if operands[2].type == A.ARM_OP_IMM else None
            registers[operands[0].reg] = (("sp", left[1]+amount) if isinstance(left,tuple) and amount is not None
                                         else left+amount if isinstance(left,int) and amount is not None else None)
        elif ins.id == A.ARM_INS_STM and unconditional:
            pointer = registers.get(operands[0].reg)
            if isinstance(pointer,tuple):
                for number, operand in enumerate(operands[1:]):
                    stack[pointer[1]+number*4] = registers.get(operand.reg)
        elif ins.id == A.ARM_INS_STR and unconditional and operands[1].type == A.ARM_OP_MEM:
            mem = operands[1].mem
            if mem.base == A.ARM_REG_SP and not mem.index:
                stack[mem.disp] = registers.get(operands[0].reg)
        if ins.id == A.ARM_INS_BL:
            target = operands[0].imm
            if target in (0x2EAC,0x153AC):
                if target == 0x153AC:
                    stack[0x3C] = registers.get(A.ARM_REG_R0)
                    pointer = ("sp",0x20)
                else:
                    pointer = registers.get(A.ARM_REG_R0)
                packet = [stack.get(pointer[1]+n*4) for n in range(8)] if isinstance(pointer,tuple) else [None]*8
                fields = dict(zip(("extended_information", "attributes", "entry", "priority", "stack_bytes"),packet[:5]))
                destination = None
                for later in instructions[index+1:index+5]:
                    lit = image.literal(later)
                    if lit and later.operands[0].reg == A.ARM_REG_R1:
                        destination = lit[1]; break
                initial = None
                if destination is not None:
                    try: initial=image.u32(destination)
                    except ValueError: pass
                out.append({"site": ins.address, "create_target":target,
                            "fields":fields, "external_stack_candidate":packet[7] if fields["attributes"] and fields["attributes"]&0x20 else None,
                            "id_destination_candidate":destination,"id_destination_initial_word":initial,
                            "status":"linear_constant_context_candidate_runtime_path_unresolved"})
            if target == 0xF67B0:
                # Exact reviewed helper: MOV r0,r5; MOV r1,r6; MOV pc,lr.
                registers[A.ARM_REG_R0] = registers.get(A.ARM_REG_R5)
                registers[A.ARM_REG_R1] = registers.get(A.ARM_REG_R6)
                registers[A.ARM_REG_LR] = None
                continue
            for reg in (A.ARM_REG_R0,A.ARM_REG_R1,A.ARM_REG_R2,A.ARM_REG_R3,A.ARM_REG_IP,A.ARM_REG_LR):
                registers[reg] = None
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, default=ROOT/"derived/factory-sequential")
    parser.add_argument("--out", type=Path, default=ROOT/"evidence/rtos")
    args = parser.parse_args()
    image = Image(args.input_dir)
    args.out.mkdir(parents=True, exist_ok=True)
    nodes=[]; edges=[]; evidence=[]
    for name,start,end in RANGES:
        nodes.append({"name":name,"start":start,"end_exclusive":end,"label_status":"role_inferred_from_reviewed_instructions"})
        decoded = image.instructions(start,end)
        evidence.extend([dict(describe(image,ins),range_name=name) for ins in decoded])
        for ins in decoded:
            if ins.id in (A.ARM_INS_BL,A.ARM_INS_B) and ins.operands[0].type == A.ARM_OP_IMM:
                edges.append({"source_range":name,"site":ins.address,"target":ins.operands[0].imm,
                              "kind":"direct_call" if ins.id==A.ARM_INS_BL else "direct_branch",
                              "conditional":ins.cc not in (A.ARM_CC_AL,A.ARM_CC_INVALID)})
    initial = image.read(0x43F914,32)
    initial_words = struct.unpack("<8I",initial)
    cb = callbacks(image)
    candidates = task_candidates(image)
    result={"schema_version":1,"decoder_provenance":image.provenance,"inputs":image.identities,
            "execution_observed":False,"hardware_equivalence":"not_verified",
            "search_boundary":"explicit selected ARM code ranges; branch words elsewhere are not automatically accepted as code",
            "nodes":nodes,"edges":edges,"initializer_callbacks":cb,
            "initial_task_descriptor":{"vma":0x43F914,"rodata_file_offset":0x114,
                                       "hex":initial.hex(),"words":list(initial_words),
                                       "extended_information":initial_words[0],"attributes":initial_words[1],"entry":initial_words[2],
                                       "priority":initial_words[3],"stack_bytes":initial_words[4],"inline_name_candidate":initial[20:28].split(b"\0")[0].decode("ascii")},
            "main_task_descriptor":{"construction_range":[0x2388,0x23BC],"packet_location":"stack",
                                    "extended_information":0,"attributes":1,"entry":0xDBAC,
                                    "priority":18,"stack_bytes":20480,"start_argument":0,
                                    "id_destination":0xC09B0624},
            "subsystem_creation_candidates":candidates,
            "unknowns":["runtime branch outcomes and actual task IDs","exact kernel family/version and public ABI names",
                        "hardware decompression equivalence","untraced initializer bodies and app hardware dependencies",
                        "tick source/units and complete IRQ/FIQ integration"]}
    result["memory_observations"] = [
        {"vma":address, "region":image.location(address,length)[0],
         "decoded_file_offset":image.location(address,length)[1],
         "hex":image.read(address,length).hex(), "purpose":purpose}
        for address,length,purpose in [
            (0x43F800,32,"zero template copied to application task packet"),
            (0x43F914,32,"initial task packet"),
            (0xC09B0624,4,"application task ID slot before runtime"),
            (0xC09B0614,4,"initial task self-ID slot before runtime")]]
    result["script_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    result["task_kernel_observations"] = {
        "ready_task_pointer": 0xC15BC200, "current_task_pointer": 0xC15BC210,
        "ready_queue_base": 0xC15BC214, "ready_queue_count":32,
        "task_lookup_base_id_zero_reserved":0xC15BC2B0,"first_pool_record":0xC15BC324,
        "pool_record_size":0x74,"pool_record_count":500,"initial_internal_state_byte":8,
        "state_byte_offset":0x23,"saved_stack_pointer_offset":0x70,
        "saved_context_bytes":0x4C,"entry_arguments":["r0=start argument","r1=extended information"],
        "public_api_family":"unidentified_TRON_like_semantics"}
    result["resolved_indirect_edges"] = [
        {"site":item["call_vma"],"target":item["target_vma"],"kind":"initializer_callback", "status":"literal_resolved_static"} for item in cb]
    result["resolved_indirect_edges"].extend([
        {"site":0x198B50,"target":0x4DF4,"literal":0x198B4C,"kind":"first_dispatch_jump","status":"literal_resolved_static"},
        {"site":0x4EC0,"target":0x52F0,"kind":"first_task_saved_pc","status":"inference_from_descriptor_ready_queue_context"},
        {"site":0x4EC0,"target":0xDBAC,"kind":"application_saved_pc","status":"inference_from_created_task_context"}])
    # Validate source controls before publishing generated evidence.
    assert len(cb)==15 and cb[2]['name']=='task' and cb[2]['target_vma']==0x3894
    assert len(candidates)==34 and candidates[0]['fields']=={'extended_information':0,'attributes':1,'entry':0x33660,'priority':20,'stack_bytes':5120}
    assert image.u32(0x198B4C)==0x4DF4 and image.u32(0x2414)==0xDBAC
    assert initial_words[:5]==(0,1,0x52F0,30,1024)
    assert image.read(0xF67B0,12).hex()=="0500a0e10610a0e10ef0a0e1"
    (args.out/"bootstrap.json").write_text(json.dumps(result,indent=2)+"\n")
    (args.out/"instructions.json").write_text(json.dumps(evidence,indent=2)+"\n")
    with (args.out/"disassembly.txt").open("w") as stream:
        previous=None
        for item in evidence:
            if item['range_name']!=previous:
                print(f"\n[{item['range_name']}]",file=stream);previous=item['range_name']
            print(f"{item['vma']:08x} off={item['decoded_file_offset']:08x} {item['bytes']} {item['mnemonic']:9s} {item['operands']}",file=stream)
            if 'literal' in item:print("  literal "+json.dumps(item['literal']),file=stream)
    lines=["digraph rtos_bootstrap {",'  rankdir=LR;']
    starts={node['start']:node['name'] for node in nodes}
    for node in nodes:lines.append(f'  "{node["start"]:#x}" [label="{node["name"]}\\n{node["start"]:#x}"];')
    for edge in edges:
        source=next(node['start'] for node in nodes if node['name']==edge['source_range'])
        if edge['target'] in starts:lines.append(f'  "{source:#x}" -> "{edge["target"]:#x}" [label="{edge["site"]:#x}"];')
    for item in cb:lines.append(f'  "0x198980" -> "{item["target_vma"]:#x}" [style=dashed,label="{item["name"]}"];')
    lines.append('  "0x198980" -> "0x4df4" [style=dashed,label="literal 0x198b4c; BX r0"];')
    lines.append('  "0x4df4" -> "0x52f0" [style=dotted,label="saved PC via ready task; static inference"];')
    lines.append('  "0x2388" -> "0xdbac" [style=dotted,label="task descriptor; static inference"];')
    lines.append('}')
    (args.out/"graph.dot").write_text('\n'.join(lines)+'\n')
    print(f"Saved {len(evidence)} instructions, {len(edges)} bounded direct edges, {len(cb)} initializer callbacks, {len(candidates)} creation candidates")
    print(args.out)

if __name__=="__main__":
    main()
