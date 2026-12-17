#!/usr/bin/env python3
"""Read-only audit of the common startup zero-state for pairing queue gates."""
import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


ANCHORS = [
    (0x2038, 'ldr', 'r0, [pc, #0x10c]', 0xc1400000),
    (0x203c, 'ldr', 'r1, [pc, #0x10c]', 0xc15bc1fc),
    (0x2044, 'ldm', 'r2!, {r4, r5, r6, r7, r8, sb, ip, lr}'),
    (0x204c, 'orrs', 'r2, r4, r5'),
    (0x2050, 'orrs', 'r4, r2, r6'),
    (0x2054, 'orrs', 'r2, r4, r7'),
    (0x2058, 'orrs', 'r4, r2, r8'),
    (0x205c, 'orrs', 'r2, r4, sb'),
    (0x2060, 'orrs', 'r4, r2, ip'),
    (0x2064, 'orrs', 'r2, r4, lr'),
    (0x2068, 'beq', '#0x2070'),
    (0x206c, 'bl', '#0x20a0'),
    (0x20a4, 'sub', 'r2, r1, r0'),
    (0x20a8, 'mov', 'r4, #0'),
    (0x20c8, 'b', '#0x20ec'),
    (0x20cc, 'stm', 'r0!, {r4, r5, r6, r7, r8, sb, ip, lr}'),
    (0x20e8, 'stm', 'r0!, {r4, r5, r6, r7, r8, sb, ip, lr}'),
    (0x20ec, 'subs', 'r2, r2, #0x100'),
    (0x20f0, 'bhs', '#0x20cc'),
    (0x2100, 'stmhs', 'r0!, {r4, r5, r6, r7, r8, sb, ip, lr}'),
    (0x2114, 'stmhs', 'r0!, {r4}'),
    (0x2128, 'strbhs', 'r4, [r0], #1'),
    (0x11053c, 'mov', 'r2, #0'),
    (0x110540, 'ldr', 'r1, [pc, #0x23c]', 0xc1422108),
    (0x110544, 'ldrb', 'r0, [r1, r2]'),
    (0x28de0, 'bl', '#0x11053c'),
    (0x28de4, 'cmp', 'r0, #1'),
    (0x254b4, 'beq', '#0x254dc'),
    (0x25314, 'ldrne', 'r1, [pc, #0x8a0]', 0xc14c7df2),
    (0x25318, 'andne', 'r0, r0, #0xff'),
    (0x2531c, 'ldrbne', 'r0, [r1, r0]'),
    (0x25320, 'cmpne', 'r0, #0'),
    (0x25328, 'bleq', '#0x14e3ac'),
    (0x110524, 'mov', 'r2, #0'),
    (0x110528, 'cmp', 'r0, #1'),
    (0x11052c, 'ldr', 'r1, [pc, #0x250]', 0xc1422108),
    (0x110530, 'movne', 'r0, #0'),
    (0x110534, 'strb', 'r0, [r1, r2]'),
]


def main():
    path = Path(sys.argv[1])
    if path.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, mnemonic, operands, *literal in ANCHORS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if literal:
            assert int(row['literal']['u32'], 16) == literal[0], row
        anchors.append(row)
    start, end = 0xc1400000, 0xc15bc1fc
    gates = {'sender_gate': 0xc1422108,
             'receiver_10070_filter': 0xc14c7df2 + 0x70,
             'receiver_10071_filter': 0xc14c7df2 + 0x71}
    assert all(start <= address < end for address in gates.values())
    assert len({*gates.values()}) == 3
    # Bounded exact/forward pointer census for the receiver-filter slice.
    # It deliberately does not rule out earlier-base aliases or computed pointers.
    lo, hi = 0xc14c7df2, 0xc14c7e64
    text_blob = im.blobs['text']
    literal_refs = []
    for off in range(0, len(text_blob)-3, 4):
        word = struct.unpack_from('<I', text_blob, off)[0]
        if ((word >> 26) & 3) != 1 or ((word >> 25) & 1) or not ((word >> 24) & 1) or not ((word >> 20) & 1) or ((word >> 16) & 15) != 15:
            continue
        pc = BASES['text'] + off
        literal_address = pc + 8 + (word & 0xfff) * (1 if (word >> 23) & 1 else -1)
        if not (BASES['text'] <= literal_address and literal_address+4 <= BASES['text']+len(text_blob)):
            continue
        value = struct.unpack_from('<I', text_blob, literal_address-BASES['text'])[0]
        if lo <= value < hi:
            literal_refs.append(dict(pc=f'0x{pc:08x}', value=f'0x{value:08x}',
                                     literal_address=f'0x{literal_address:08x}'))
    assert literal_refs == [dict(pc='0x00025314', value='0xc14c7df2',
                                 literal_address='0x00025bbc')], literal_refs
    aligned_pointers = []
    for section in ('rodata', 'data'):
        blob = im.blobs[section]
        for off in range(0, len(blob)-3, 4):
            value = struct.unpack_from('<I', blob, off)[0]
            if lo <= value < hi:
                aligned_pointers.append(dict(section=section, address=f'0x{BASES[section]+off:08x}',
                                             value=f'0x{value:08x}'))
    assert aligned_pointers == [], aligned_pointers
    result = dict(
        scope='Conditional common startup BSS zero-state, not observed live camera RAM.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        bss={'start': f'0x{start:08x}', 'end_exclusive': f'0x{end:08x}',
             'length': end-start, 'first_probe_bytes': 32,
             'clear_condition': 'OR of first eight 32-bit words is nonzero',
             'skip_condition': 'first eight 32-bit words all zero'},
        gate_locations={name: dict(address=f'0x{address:08x}', offset=address-start)
                        for name, address in gates.items()},
        bounded_filter_slice_pointer_census={
            'interval': [f'0x{lo:08x}', f'0x{hi:08x}'],
            'aligned_A32_PC_literal_loads': literal_refs,
            'aligned_rodata_data_words': aligned_pointers,
            'limit': 'Does not include earlier-base aliases, computed pointers, DMA or code outside canonical sections.'},
        path_implications={'if_clear_called': 'all three bytes zero on return from 0x20a0',
                           'if_clear_skipped': 'no conclusion about these three bytes from this startup branch',
                           'later_writes': 'unbounded by this audit'},
        windows={'startup_probe': im.disasm(0x2038, 0x2070),
                 'full_clear': im.disasm(0x20a0, 0x2134),
                 'sender_gate': im.disasm(0x28ddc, 0x28dec) + im.disasm(0x110524, 0x11054c),
                 'receiver_filter': im.disasm(0x25304, 0x2532c)})
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'checked {len(anchors)} A32 anchors and three BSS gate placements; output {path}')


if __name__ == '__main__':
    main()
