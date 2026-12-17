#!/usr/bin/env python3
"""Read-only A32 proof of the two local 0x14fe54(1) guard continuations."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x14fe54: ('push', '{r4, r5, r6, r7, sl, lr}'),
    0x14fe5c: ('mov', 'r4, r0'),
    0x14fe60: ('ldr', 'r6, [pc, #-0x60]'),
    0x14fe68: ('str', 'r0, [r6, #0x3c]'),
    0x14fe6c: ('ldr', 'r0, [r6, #0x24]'),
    0x14fe70: ('cmp', 'r0, #1'),
    0x14fe74: ('ldrne', 'r0, [r6, #0x4d8]'),
    0x14fe78: ('cmpne', 'r0, #1'),
    0x14fe7c: ('bne', '#0x150060'),
    0x14fe80: ('add', 'r5, r6, #0x30'),
    0x14fe84: ('bl', '#0x150894'),
    0x14fe88: ('bl', '#0x18e000'),
    0x14fe8c: ('ldr', 'r0, [r6, #0x4d8]'),
    0x14fe90: ('cmp', 'r0, #1'),
    0x14fe94: ('cmpeq', 'r4, #1'),
    0x14fe98: ('bne', '#0x14fec8'),
    0x14fea4: ('bl', '#0xf56f4'),
    0x14fea8: ('str', 'r0, [r6, #0x4d8]'),
    0x14febc: ('bl', '#0x190b9c'),
    0x14fec4: ('b', '#0x150024'),
    0x14fec8: ('cmp', 'r4, #0'),
    0x14fecc: ('bne', '#0x14ffec'),
    0x14ffec: ('ldr', 'r0, [r6, #0x4d8]'),
    0x14fff0: ('cmp', 'r0, #1'),
    0x14fff4: ('bne', '#0x150030'),
    0x150024: ('ldr', 'r0, [r6, #0x64]'),
    0x150028: ('bl', '#0x163de8'),
    0x15002c: ('b', '#0x150060'),
    0x150030: ('mov', 'sl, r5'),
    0x150038: ('ldr', 'r7, [r6, #0x58]'),
    0x150040: ('bl', '#0x10a990'),
    0x15004c: ('stm', 'r4, {r0, r7, sl, ip}'),
    0x150054: ('bl', '#0x273f0'),
    0x150058: ('mov', 'r0, #2'),
    0x15005c: ('str', 'r0, [r6, #0x24]'),
    0x150060: ('b', '#0x27e00'),
    0x27e00: ('add', 'sp, sp, #0x58'),
    0x27e04: ('pop', '{r4, r5, r6, r7, sl, pc}'),
    0x150894: ('mov', 'r0, r5'),
    0x150898: ('mov', 'r1, #0xb'),
    0x15089c: ('mov', 'pc, lr'),
    0x18e000: ('mov', 'r2, r1'),
    0x18e004: ('mov', 'r1, #0'),
    0x18e008: ('b', '#0x18dafc'),
    0x18db84: ('subs', 'r2, r2, #4'),
    0x18db88: ('strhs', 'ip, [r3], #4'),
    0x18dba0: ('strb', 'r1, [r3], #1'),
    0x163de8: ('push', '{r4, r5, r6, lr}'),
    0x163dec: ('bl', '#0x3fefdc'),
    0x163e20: ('popne', '{r4, r5, r6, pc}'),
    0x163e54: ('bl', '#0x273f0'),
    0x3fefdc: ('mov', 'r4, r0'),
    0x3fefe0: ('mov', 'r5, r1'),
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    anchors = []
    for address, expected in ANCHORS.items():
        row = image.disasm(address, address+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert int(image.disasm(0x14fe60, 0x14fe64)[0]['literal']['u32'], 16) == 0xc1433f70
    base = 0xc1433f70
    guard24, guard4d8 = base+0x24, base+0x4d8
    stage_start, stage_end = base+0x30, base+0x30+0xb
    start_store, end_store = base+0x3c, base+0x40
    assert all(not (start <= guard < end) for guard in (guard24, guard4d8)
               for start, end in ((stage_start, stage_end), (start_store, end_store)))
    result = {
        'scope': 'Two local 0x14fe54(1) paths under normal returns, stable guard words until their reads, and the bounded prelude writes. No claim of runtime reachability, completed pairing, persistent storage, or absence of transitive side effects.',
        'manifest_sha256': sha((image.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'guards': {'plus_0x24': f'0x{guard24:08x}', 'plus_0x4d8': f'0x{guard4d8:08x}'},
        'prelude_writes': [
            {'range': [f'0x{start_store:08x}', f'0x{end_store:08x}'], 'pc': '0x0014fe68'},
            {'range': [f'0x{stage_start:08x}', f'0x{stage_end:08x}'], 'pcs': ['0x0014fe84', '0x0014fe88']},
        ],
        'conditional_states': [
            {'argument': 1, 'guard24': 1, 'guard4d8': 0,
             'branch_pcs': ['0x0014fe7c', '0x0014fe98', '0x0014fecc', '0x0014fff4'],
             'local_call': '0x000273f0', 'call_site': '0x00150054',
             'later_store': {'address': f'0x{guard24:08x}', 'value': 2, 'pc': '0x0015005c'}},
            {'argument': 1, 'guard24': 0, 'guard4d8': 1,
             'branch_pcs': ['0x0014fe7c', '0x0014fe98', '0x0014fec4'],
             'local_call': '0x00163de8', 'call_site': '0x00150028',
             'note': '0x163de8 may return at 0x163e20; it calls 0x273f0 only on its own accepted branch.'},
            {'argument': 1, 'guard24': 0, 'guard4d8': 0,
             'branch_pcs': ['0x0014fe7c'], 'local_call': None,
             'exit': '0x00150060 to shared epilogue 0x00027e00'},
        ],
        'windows': {
            'entry_and_split': image.disasm(0x14fe54, 0x14fed0),
            'second_split_and_calls': image.disasm(0x14ffec, 0x150064),
            'stage_helper': image.disasm(0x150894, 0x1508a0),
            'byte_zero_wrapper': image.disasm(0x18e000, 0x18e00c),
            'byte_zero_small_tail': image.disasm(0x18db84, 0x18dbac),
            '163de8_acceptance': image.disasm(0x163de8, 0x163e5c),
        },
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(anchors)} A32 anchors; guard24-only -> 0x273f0; guard4d8 -> 0x163de8; prelude ranges disjoint')


if __name__ == '__main__':
    main()
