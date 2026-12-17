#!/usr/bin/env python3
"""Read-only proof of the saved C-recompute callback's enqueue/dequeue route."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x26040: ('bl', '#0x25d98'),
    0x25db4: ('bl', '#0x203e4'),
    0x203f4: ('ldr', 'r0, [pc, #0x3b8]'),
    0x203f8: ('bl', '#0x127248'),
    0x127250: ('ldr', 'r0, [pc, #0x98]'),
    0x127254: ('str', 'r0, [r4]'),
    0x2042c: ('ldr', 'r1, [pc, #0x39c]'),
    0x20430: ('ldr', 'r0, [pc, #0x39c]'),
    0x20438: ('str', 'r0, [r1]'),
    0x28828: ('ldr', 'r6, [pc, #0x58c]'),
    0x2882c: ('ldr', 'r0, [r6]'),
    0x28830: ('bl', '#0x5a218'),
    0x5a21c: ('bl', '#0xe144'),
    0xe144: ('mov', 'r4, r0'),
    0x5a254: ('cmp', 'r4, #0'),
    0x5a260: ('ldr', 'r0, [pc, #0xf8]'),
    0x5a268: ('str', 'r4, [r0]'),
    0x5a274: ('bl', '#0x5afe8'),
    0x5afe8: ('ldr', 'r1, [pc, #-0xc88]'),
    0x5afec: ('mov', 'ip, #0xf'),
    0x5a278: ('stm', 'r1, {r4, ip}'),
    0x2883c: ('bl', '#0x28ddc'),
    0x28de0: ('bl', '#0x11053c'),
    0x28de4: ('cmp', 'r0, #1'),
    0x110540: ('ldr', 'r1, [pc, #0x23c]'),
    0x110544: ('ldrb', 'r0, [r1, r2]'),
    0x28840: ('bne', '#0x288bc'),
    0x28844: ('mov', 'r0, #0'),
    0x28848: ('bl', '#0x5a480'),
    0x5a48c: ('bl', '#0x2fdd2c'),
    0x2fdd30: ('mov', 'r4, r0'),
    0x5a498: ('cmp', 'r4, #0'),
    0x5a49c: ('bne', '#0x5a518'),
    0x5a4a0: ('ldr', 'r5, [pc, #-0x140]'),
    0x5a4a4: ('bl', '#0x3d1f3c'),
    0x3d1f3c: ('ldr', 'r4, [r5]'),
    0x3d1f40: ('cmp', 'r4, #0'),
    0x5a4a8: ('beq', '#0x5a548'),
    0x5a4b4: ('blx', 'r4'),
    0x14de80: ('bl', '#0x149fd0'),
    0x14de84: ('ldr', 'r0, [r0, #0x41c]'),
    0x14de88: ('blx', 'r0'),
    0x14de8c: ('bl', '#0x14e8ac'),
    0x14e8bc: ('add', 'r0, r4, #8'),
    0x14e8c0: ('bl', '#0x265b8'),
    0x2664c: ('str', 'r0, [r4]'),
    0x2b224: ('ldr', 'r1, [pc, #-0x6cc]'),
    0x2b228: ('ldr', 'r0, [r1]'),
}


def main():
    out=Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im=Image()
    anchors=[]
    for addr,want in ANCHORS.items():
        row=im.disasm(addr,addr+4)[0]
        assert (row['mnemonic'],row['operands'])==want,row
        anchors.append(row)
    literals={
        0x203f4:0xc140f52c,
        0x127250:0x14de4c,
        0x28828:0xc140f52c,
        0x5a260:0xc150ed08,
        0x5afe8:0xc1417dcc,
        0x5a4a0:0xc1417dcc,
        0x2042c:0xc1409898,
        0x20430:0xa1b2c3d4,
        0x110540:0xc1422108,
        0x2b224:0xc1409898,
    }
    for addr,value in literals.items():
        assert im.disasm(addr,addr+4)[0]['literal']['u32']==f'0x{value:08x}'
    branches=im.branch_candidates([0x25d98,0x203e4,0x127248,0x5a218,0x5a480,0x14e8ac])
    assert any(x['vma']=='0x00028830' for x in branches['0x0005a218'])
    assert any(x['vma']=='0x00028848' for x in branches['0x0005a480'])
    assert any(x['vma']=='0x0014de8c' for x in branches['0x0014e8ac'])
    result={
        'scope':'Conditional saved pointer registration and direct software callback handoff to C recompute. Does not prove active runtime pointers, startup order, or touch-free reachability.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'anchors':anchors,
        'literal_values':{f'0x{k:08x}':f'0x{v:08x}' for k,v in literals.items()},
        'branch_candidates':branches,
        'windows':{
            'one_upstream_entry':im.disasm(0x26024,0x26050)+im.disasm(0x25d98,0x25dc0),
            'install_object_pointer_and_status_sentinel':im.disasm(0x203e4,0x20440)+im.disasm(0x127248,0x12725c),
            'register_callback':im.disasm(0x28814,0x2884c)+im.disasm(0x5a218,0x5a28c)+im.disasm(0x5afe8,0x5aff4),
            'status_gate':im.disasm(0x28ddc,0x28dec)+im.disasm(0x11053c,0x11054c),
            'consume_callback':im.disasm(0x5a480,0x5a4c0)+im.disasm(0x2fdd2c,0x2fdd3c)+im.disasm(0x3d1f3c,0x3d1f48),
            'recompute_C_after_gui_callback':im.disasm(0x14de70,0x14de94)+im.disasm(0x14e8ac,0x14e8c8)+im.disasm(0x2b224,0x2b230)+im.disasm(0x26648,0x26654),
        },
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; {len(literals)} literal identities; conditional callback handoff')


if __name__=='__main__':
    main()
