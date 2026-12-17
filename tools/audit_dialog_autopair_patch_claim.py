#!/usr/bin/env python3
"""Read-only fact-check of the historical 0x150378 NOP auto-pair claim."""
import json
import sys
from pathlib import Path

from trusted_image import Image, ROOT, sha


ANCHORS = {
    0x150244: ('cmp', 'r7, #1'),
    0x150248: ('beq', '#0x150260'),
    0x150254: ('bne', '#0x150260'),
    0x15025c: ('beq', '#0x150284'),
    0x150264: ('beq', '#0x150284'),
    0x15027c: ('bne', '#0x150818'),
    0x150280: ('b', '#0x15038c'),
    0x150300: ('bl', '#0x163a64'),
    0x150304: ('cmp', 'r0, #0'),
    0x150308: ('bne', '#0x15023c'),
    0x15031c: ('bl', '#0x1900c0'),
    0x150320: ('cmp', 'r0, #0'),
    0x150324: ('bne', '#0x1503cc'),
    0x150368: ('cmp', 'r7, #1'),
    0x15036c: ('beq', '#0x15037c'),
    0x150370: ('bl', '#0x14b858'),
    0x150374: ('cmp', 'r0, #0'),
    0x150378: ('beq', '#0x150398'),
    0x15037c: ('bl', '#0x1508a0'),
    0x15038c: ('mov', 'r0, #1'),
    0x150390: ('bl', '#0x14fe54'),
    0x150394: ('b', '#0x150818'),
    0x150398: ('mov', 'r0, #1'),
    0x15039c: ('bl', '#0x1862fc'),
    0x1503cc: ('b', '#0x15023c'),
    0x15023c: ('bl', '#0x150874'),
    0x150240: ('b', '#0x1504a0'),
    0x14fe5c: ('mov', 'r4, r0'),
    0x14fe60: ('ldr', 'r6, [pc, #-0x60]'),
    0x14fe6c: ('ldr', 'r0, [r6, #0x24]'),
    0x14fe70: ('cmp', 'r0, #1'),
    0x14fe74: ('ldrne', 'r0, [r6, #0x4d8]'),
    0x14fe78: ('cmpne', 'r0, #1'),
    0x14fe7c: ('bne', '#0x150060'),
    0x14fe8c: ('ldr', 'r0, [r6, #0x4d8]'),
    0x14fe94: ('cmpeq', 'r4, #1'),
    0x14fe98: ('bne', '#0x14fec8'),
    0x14fec4: ('b', '#0x150024'),
    0x14fec8: ('cmp', 'r4, #0'),
    0x14fecc: ('bne', '#0x14ffec'),
    0x14fedc: ('bl', '#0x1919e8'),
    0x14ffec: ('ldr', 'r0, [r6, #0x4d8]'),
    0x150024: ('ldr', 'r0, [r6, #0x64]'),
    0x150028: ('bl', '#0x163de8'),
    0x150054: ('bl', '#0x273f0'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for at, expected in ANCHORS.items():
        row = im.disasm(at, at + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        rows.append(row)
    assert im.read(0x150378, 4).hex() == '0600000a'
    assert im.disasm(0x14fe60, 0x14fe64)[0]['literal']['u32'] == '0xc1433f70'
    old_spec = ROOT / 'agent-tasks/REPACKED_FIRMWARE_AND_HEADLESS_PAIRING_SPEC.md'
    lines = old_spec.read_text().splitlines()
    needles = ('мгновенно попадает', 'готов к записи', 'цикл вызовов `rand()`')
    claim_lines = []
    for needle in needles:
        hits = [(n, line.strip()) for n, line in enumerate(lines, 1) if needle in line]
        assert hits, needle
        claim_lines.extend({'line': n, 'text': line} for n, line in hits)
    result = {
        'scope': 'Fact-check of historical NOP claim against canonical original A32 only; no patched image execution, no camera outcome',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'historical_spec': str(old_spec),
        'historical_spec_sha256': sha(old_spec.read_bytes()),
        'historical_claim_lines': claim_lines,
        'anchors': rows,
        'windows': {
            'pre_site_branches': im.disasm(0x150240, 0x150284) + im.disasm(0x150300, 0x150328),
            'patch_site_and_exits': im.disasm(0x150368, 0x1503a0) + im.disasm(0x1503c8, 0x1503d0),
            'callee_entry_guard': im.disasm(0x14fe54, 0x14fe80),
            'callee_arg_one_split': im.disasm(0x14fe88, 0x14fed0),
            'callee_arg_one_continuations': im.disasm(0x14ffec, 0x150060),
        },
        'logical_controls': {
            'patched_instruction_hypothetical': '0x00150378: e1a00000 MOV r0,r0; affects only executions reaching this PC',
            'pre_site_bypass_1': '0x150308 nonzero 0x163a64 result -> 0x15023c -> 0x1504a0',
            'pre_site_bypass_2': '0x150324 nonzero 0x1900c0 result -> 0x1503cc -> 0x15023c -> 0x1504a0',
            'callee_early_return': 'neither [c1433f94] nor [c14344448] equals 1 -> 0x150060',
            'rand_loop_scope': '0x14fedc is reached on r4==0 arm of 0x14fec8; 0x150390 supplies r0=1',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(rows)} A32 anchors and historical claim source')


if __name__ == '__main__':
    main()
