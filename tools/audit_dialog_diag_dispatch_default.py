#!/usr/bin/env python3
"""Read-only proof of the saved 10bab4 selector and its default target."""
import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


ANCHORS = {
    0x0010bab4: ('push', '{r4, r5, r6, r7, sl, lr}'),
    0x0010bac0: ('bl', '#0x108cf4'),
    0x0010bac4: ('subs', 'r5, r5, #0xf6'),
    0x0010bac8: ('bhs', '#0x10baf0'),
    0x0010bacc: ('adds', 'r5, r5, #0xf1'),
    0x0010bad0: ('ldr', 'r0, [pc, #0x694]'),
    0x0010bad8: ('add', 'r0, r0, #0x60'),
    0x0010badc: ('mov', 'r1, #0x2f'),
    0x0010bae0: ('bl', '#0x18e764'),
    0x0010bae4: ('ldr', 'r1, [pc, #0x684]'),
    0x0010bae8: ('add', 'r0, r0, r1'),
    0x0010baec: ('mov', 'pc, r0'),
    0x0010bb48: ('bl', '#0x108d38'),
    0x0010be18: ('mov', 'r4, #1'),
    0x0010be1c: ('bl', '#0x109198'),
    0x00108cf4: ('mov', 'r0, #1'),
    0x00108cf8: ('b', '#0x10d75c'),
    0x0010d75c: ('cmp', 'r0, #1'),
    0x0010d760: ('ldr', 'r1, [pc, #0xb4]'),
    0x0010d764: ('b', '#0xee75c'),
    0x000ee75c: ('movne', 'r0, #0'),
    0x000ee760: ('b', '#0x1a414'),
    0x0001a414: ('strb', 'r0, [r1]'),
    0x0001a418: ('bx', 'lr'),
    0x0018e764: ('mov', 'ip, sp'),
    0x0018e77c: ('ldrb', 'r4, [r0, r3]'),
    0x0018e780: ('cmp', 'r2, r4'),
    0x0018e784: ('movhi', 'ip, r3'),
    0x0018e788: ('movlo', 'r1, r3'),
    0x0018e7ac: ('ldrh', 'r0, [r0, #-2]'),
    0x0018e7b0: ('b', '#0x18df34'),
    0x00310340: ('bl', '#0x310ec0'),
    0x0031040c: ('bl', '#0x310ec0'),
    0x00310ec0: ('push', '{r1, r2, lr}'),
    0x00310ecc: ('ldr', 'r0, [pc, #0x64]'),
    0x00310ed0: ('b', '#0x3099d0'),
    0x003099d0: ('mov', 'r1, #4'),
    0x003099d4: ('bl', '#0x2fe740'),
    0x002fe87c: ('blx', 'ip'),
}


def simulate_lookup(key, table):
    """Model only 18e774..7ac unsigned comparisons for this key."""
    hi = len(table)
    lo = -1
    steps = []
    while True:
        mid = (hi + lo) // 2
        byte = table[mid]
        relation = 'hi' if key > byte else 'lo' if key < byte else 'eq'
        steps.append(dict(index=mid, byte=f'0x{byte:02x}', relation=relation))
        if relation == 'eq':
            return steps, mid
        if relation == 'hi':
            lo = mid
        else:
            hi = mid
        if lo + 1 == hi:
            return steps, None


def main():
    dest = Path(sys.argv[1])
    if dest.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row)
        anchors.append(row)
    fixed = {0x10bad0:0x54be1e, 0x10bae4:0x10baf0,
             0x10d760:0xc1513684, 0x310ecc:0x10bab4}
    assert all(im.disasm(a,a+4)[0]['literal']['u32'] == f'0x{v:08x}'
               for a,v in fixed.items())
    table_addr = 0x54be1e + 0x60
    assert table_addr == 0x54be7e
    table = im.read(table_addr, 0x2f)
    assert len(table) == 47 and list(table) == sorted(table)
    selector_return = 1  # MOV #1; EQ path through EE75C; STRB preserves R0
    after_sub = (selector_return - 0xf6) & 0xffffffff
    assert selector_return < 0xf6  # BHS at 10bac8 not taken
    key = (after_sub + 0xf1) & 0xffffffff
    assert key == 0xfffffffc and key > max(table)
    steps, match = simulate_lookup(key, table)
    assert match is None and steps[-1]['index'] == 46
    default = struct.unpack('<H', im.read(table_addr-2,2))[0]
    assert default == 0x0328
    target = 0x10baf0 + default
    assert target == 0x10be18 and target != 0x10bb48
    import struct as _struct
    exact_case_pointer=[]
    for name,blob in im.blobs.items():
        pattern=_struct.pack('<I',0x10bb48)
        pos=blob.find(pattern)
        while pos!=-1:
            exact_case_pointer.append(dict(section=name,vma=f'0x{BASES[name]+pos:08x}',aligned=pos%4==0))
            pos=blob.find(pattern,pos+1)
    assert not exact_case_pointer
    assert not im.branch_candidates([0x10bb48])['0x0010bb48']
    result=dict(scope='Saved-code local entry 10bab4 through selector 108cf4 and unsigned binary lookup; not a proof of all runtime entry routes or transport.',
                manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                auditor_sha256=sha(Path(__file__).read_bytes()),
                anchors=anchors,
                literals={f'0x{a:08x}':f'0x{v:08x}' for a,v in fixed.items()},
                table=im.span(table_addr, len(table)),
                default_halfword=im.span(table_addr-2,2),
                calculation=dict(selector_return=selector_return,
                                 after_first_sub=f'0x{after_sub:08x}',
                                 lookup_key=f'0x{key:08x}',
                                 lookup_steps=steps,
                                 table_min=f'0x{min(table):02x}',table_max=f'0x{max(table):02x}',
                                 default_offset=f'0x{default:04x}',
                                 default_target=f'0x{target:08x}',
                                 diag_case='0x0010bb48'),
                diag_case_direct_branches=[],diag_case_exact_pointer_hits=exact_case_pointer,
                windows={
                    'entry':im.disasm(0x10bab4,0x10baf4),
                    'diag_case':im.disasm(0x10bb38,0x10bb50),
                    'default_case':im.disasm(0x10be18,0x10be24),
                    'constant_selector':im.disasm(0x108cf4,0x108cfc),
                    'selector_adapter':im.disasm(0x10d75c,0x10d768),
                    'selector_final':im.disasm(0xee75c,0xee764)+im.disasm(0x1a414,0x1a41c),
                    'lookup':im.disasm(0x18e764,0x18e7b4),
                    'packet_caller':im.disasm(0x310318,0x310350),
                    'wrapper':im.disasm(0x310ec0,0x310ed4),
                    'invoke':im.disasm(0x2fe864,0x2fe880),
                },
                limitations=['This establishes the saved selector path when 10bab4 is entered at its prologue and helpers return normally; code modification, entry into the middle or another component is not excluded.',
                             'The raw packet parser reaches 10bab4 through an indirect wrapper, but the external transport is not proven by this local chain.',
                             'A default dispatch result says nothing about other possible RAM-read services.'])
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('10bab4 selector 1 -> unsigned key fffffffc -> default 10be18; DIAG case not selected')


if __name__=='__main__':main()
