#!/usr/bin/env python3
"""SHA-bound map of direct HTTP RC type emitters to 23-way internal dispatch."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


EXPECTED = [
    (14, 'RCMeteringModeSet', 0x14, 1, 0x162880),
    (15, 'RCFocusModeSet', 0x15, 2, 0x162890),
    (16, 'RCImageQualitySet', 0x16, 3, 0x162900),
    (17, 'RCImageAspect', 0x17, 4, 0x162908),
    (18, 'RCFileFormatSet', 0x18, 5, 0x162910),
    (19, 'RCDriveModeSet', 0x19, 6, 0x16296c),
    (21, 'RCShutterSpeedSet', 0x1b, 8, 0x1629b0),
    (22, 'RCEVSet', 0x1c, 9, 0x1629b8),
    (23, 'RCISOSet', 0x1d, 10, 0x1629c0),
    (25, 'RCChooseColorMode', 0x1f, 12, 0x162a10),
    (26, 'RCSwitchDialMode', 0x20, 13, 0x162a4c),
    (40, 'RCVideoFormatSet', 0x25, 18, 0x162ba4),
]
DIRECT_TARGETS = {0x14fe54,0x1862fc,0x186000,0x185f70,
                  0x253b4,0x14e3ac,0x1499bc}
CALL_MNEMONICS = {'bl','bleq','blne','blcs','blcc','blmi','blpl','blvs','blvc',
                  'blhi','blls','blge','bllt','blgt','blle','blal','blx'}


def main():
    dest = Path(sys.argv[1])
    if dest.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    base = 0x6b86ac
    commands = []
    for index in range(45):
        pair = base + index*8
        name_pointer = im.u32(pair)
        handler = im.u32(pair+4)
        commands.append(dict(index=index,name=im.string(name_pointer),
                             name_pointer=f'0x{name_pointer:08x}',handler=handler,
                             pair=im.span(pair,8)))
    assert all(commands[i]['handler'] < commands[i+1]['handler'] for i in range(44))
    assert commands[-1]['handler'] == 0x1566b0

    table = [im.u32(0x833044+index*4) for index in range(23)]
    assert len(table) == 23 and table[13] == 0x162a4c
    assert all(0x162000 <= target < 0x163000 for target in table)

    emitters = []
    for index, command in enumerate(commands):
        start = command['handler']
        end = commands[index+1]['handler'] if index+1 < 45 else 0x1567a0
        rows = im.disasm(start,end)
        for pos,row in enumerate(rows):
            if row['mnemonic'] != 'bl' or row['operands'] != '#0x1569c0':
                continue
            assert pos and rows[pos-1]['mnemonic'] == 'mov'
            operand = rows[pos-1]['operands']
            assert operand.startswith('r2, #'),(command['name'],row,operand)
            kind = int(operand.split('#',1)[1],0)
            assert 0x13 <= kind < 0x13+len(table)
            slot = kind-0x13
            emitters.append(dict(index=index,name=command['name'],
                                 handler=f'0x{start:08x}',call=row,
                                 type_setter=rows[pos-1],type=f'0x{kind:x}',
                                 case_index=slot,case_target=f'0x{table[slot]:08x}'))
    assert [(e['index'],e['name'],int(e['type'],16),e['case_index'],
             int(e['case_target'],16)) for e in emitters] == EXPECTED

    selected = sorted({e['case_index'] for e in emitters})
    cases = []
    all_direct_hits = []
    for slot in selected:
        start = table[slot]
        end = table[slot+1] if slot+1 < 23 else 0x162bd0
        # Case 13 has an inlined literal/string pool after its branch at 0x162a88.
        if slot == 13:
            end = 0x162a8c
        rows = im.disasm(start,end)
        calls = [row for row in rows if row['mnemonic'] in CALL_MNEMONICS and row['operands'].startswith('#')]
        tails = [row for row in rows if row['mnemonic'] == 'b' and row['operands'].startswith('#')]
        direct_hits = [row for row in calls+tails if int(row['operands'][1:],16) in DIRECT_TARGETS]
        all_direct_hits.extend(direct_hits)
        cases.append(dict(index=slot,start=f'0x{start:08x}',end_exclusive=f'0x{end:08x}',
                          instructions=rows,call_edges=calls,unconditional_branch_edges=tails,
                          direct_named_target_hits=direct_hits))
    assert not all_direct_hits

    anchors={
        0x156890:('mov','sb, r6'),
        0x1568a0:('ldr','r1, [pc, #-0xd8]'),
        0x1568fc:('ldreq','ip, [r0, #0x38]'),
        0x156938:('ldr','r0, [r5]'),
        0x15693c:('cmp','r0, #0x12'),
        0x156958:('ldr','r1, [r5, #4]'),
        0x156960:('ldr','r1, [r1]'),
        0x156964:('sub','r0, r0, #0x13'),
        0x156968:('bl','#0x1623f8'),
        0x1569c0:('str','r0, [r1]'),
        0x1569c8:('movge','r0, r2'),
        0x1569cc:('stmge','r7, {r0, r1}'),
        0x16240c:('ldr','r1, [pc, #0x374]'),
        0x162410:('bl','#0x322414'),
        0x322414:('mov','r4, r0'),
        0x162420:('ldr','r3, [sp, r4, lsl #2]'),
        0x162428:('blx','r3'),
    }
    checked=[]
    for pc,expected in anchors.items():
        row=im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,(hex(pc),row)
        checked.append(row)
    assert im.disasm(0x1568a0,0x1568a4)[0]['literal']['u32']=='0x006b86ac'
    assert im.disasm(0x16240c,0x162410)[0]['literal']['u32']=='0x00833044'

    result=dict(scope='45 saved HTTP name/handler pairs; exact direct bl 1569c0 in adjacent handler intervals; 12 positive type/case routes and bounded first-hop case edges only.',
                manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                auditor_sha256=sha(Path(__file__).read_bytes()),
                table=im.span(0x833044,23*4),
                commands=commands,emitters=emitters,cases=cases,
                checked_wrapper_anchors=checked,
                wrapper_windows={'lookup':im.disasm(0x156890,0x156924),
                                 'type_dispatch':im.disasm(0x156938,0x156974),
                                 'pair_store':im.disasm(0x1569c0,0x1569d8),
                                 'case_lookup':im.disasm(0x1623f8,0x162430),
                                 'index_helper':im.disasm(0x322414,0x32241c)},
                limitations=[
                    'Handler intervals are a bounded positive direct-call search, not a complete function/control-flow partition.',
                    'Case windows include direct branch/call edges only; transitive callees, shared tails, indirect calls and asynchronous effects are unresolved.',
                    'No direct named target in these windows is not proof of absence of any route to GUI event or gate writer.',
                    'The HTTP parser, result sign, table selection, mode availability and live RAM state remain runtime conditions.',
                ])
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(commands)} command pairs; {len(emitters)} direct typed emitters; {len(cases)} selected cases')


if __name__=='__main__': main()
