#!/usr/bin/env python3
"""Read-only proof of the conditional 01 01 80 54 startup FIFO producer."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2f6a4c, 'bl', '#0x2f6130'),
    (0x2f6160, 'bl', '#0x2f6fd8'),
    (0x2f6168, 'mov', 'r5, r0'),
    (0x2f616c, 'bl', '#0xef4fc'),
    (0xef4fc, 'ldr', 'r0, [r1]'),
    (0xef500, 'cmn', 'r0, #1'),
    (0x2f6174, 'mov', 'r0, #0x280'),
    (0x2f6178, 'bl', '#0x2f6fd8'),
    (0x2f6180, 'and', 'r0, r0, #1'),
    (0x2f6188, 'and', 'r8, r0, #0xff'),
    (0x2f61a4, 'mov', 'r0, #0x30c'),
    (0x2f61a8, 'bl', '#0x2f6fd8'),
    (0x2f61b0, 'str', 'r0, [sp, #0x14]'),
    (0x2f6204, 'tst', 'r1, #0x100000'),
    (0x2f620c, 'orrne', 'r0, r0, #0x100000'),
    (0x2f6210, 'strne', 'r0, [sp, #0x14]'),
    (0x2f6228, 'mov', 'r0, #0x314'),
    (0x2f6230, 'tst', 'r0, #0x1000000'),
    (0x2f624c, 'ldr', 'r0, [sp, #0x14]'),
    (0x2f6254, 'lsrs', 'fp, r0, #0x1f'),
    (0x2f6270, 'ldr', 'r6, [sp, #0x14]'),
    (0x2f62e0, 'cmp', 'fp, #0'),
    (0x2f6308, 'lsls', 'r0, r0, #5'),
    (0x2f632c, 'ldr', 'r0, [pc, #0x3d0]'),
    (0x2f6334, 'tst', 'r0, r6'),
    (0x2f6338, 'beq', '#0x2f6410'),
    (0x2f633c, 'ldr', 'r0, [sp, #0x14]'),
    (0x2f6340, 'lsls', 'r1, r0, #0x17'),
    (0x2f6344, 'bmi', '#0x2f6560'),
    (0x2f6348, 'lsls', 'r0, r0, #0x16'),
    (0x2f634c, 'bpl', '#0x2f6374'),
    (0x2f6350, 'and', 'r0, r5, #0xc'),
    (0x2f6354, 'lsr', 'r5, r0, #2'),
    (0x2f6358, 'cmp', 'r5, #1'),
    (0x2f635c, 'ldreq', 'r4, [pc, #0x3a4]'),
    (0x2f6360, 'beq', '#0x2f678c'),
    (0x2f678c, 'ldr', 'r1, [pc, #-0xb0]'),
    (0x2f6790, 'lsl', 'r0, r4, #0x10'),
    (0x2f6794, 'orr', 'r4, r1, r0, lsr #16'),
    (0x2f6798, 'str', 'r4, [sp]'),
    (0x2f67c4, 'cmp', 'r8, #0'),
    (0x2f67c8, 'beq', '#0x2f67e8'),
    (0x2f67cc, 'orr', 'r4, r4, #0x800'),
    (0x2f67d0, 'str', 'r4, [sp]'),
    (0x2f6804, 'ldrb', 'r3, [sp]'),
    (0x2f6f40, 'ldrb', 'r2, [sp, #1]'),
    (0x2f6f44, 'ldrb', 'r1, [sp, #2]'),
    (0x2f680c, 'ldrb', 'r0, [sp, #3]'),
    (0x2f6810, 'bl', '#0x2f6070'),
    (0x2f6ff8, 'orr', 'r0, r0, #0x22000000'),
    (0x2f6ffc, 'ldr', 'r1, [r0]'),
    (0x2f609c, 'cmp', 'r6, r5, lsl #16'),
    (0x2f6104, 'cmp', 'r5, #0x40'),
]


def branch(status_30c, value_21c, r8, count=0):
    """Only the chosen literal branch; other paths are intentionally out of scope."""
    if status_30c & (1 << 20): return dict(selected=False, reason='fp bit20')
    if status_30c & (1 << 26): return dict(selected=False, reason='earlier bit26')
    if not status_30c & 0x0003ff00: return dict(selected=False, reason='masked status empty')
    if status_30c & (1 << 8): return dict(selected=False, reason='bit8 diverts')
    if not status_30c & (1 << 9): return dict(selected=False, reason='bit9 absent')
    if value_21c & 0xc != 4: return dict(selected=False, reason='bits 3:2 not 01')
    word = 0x01018054 | (0x800 if r8 else 0)
    b = word.to_bytes(4, 'little')[::-1]
    admitted = count < 0x40  # 01 01 passes the earlier FIFO filter
    return dict(selected=True, word=f'0x{word:08x}', fifo_bytes=b.hex(' '),
                enqueued=admitted, match=admitted and b[2:] == b'\x80\x54')


def main():
    out = Path(sys.argv[1])
    if out.exists(): raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors=[]
    for pc,mnemonic,operands in ANCHORS:
        row=im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==(mnemonic,operands),(hex(pc),row)
        anchors.append(row)
    literals={0x2f635c:0x02018054,0x2f678c:0x01010000,
              0x2f632c:0x0003ff00,0x2f6150:0xc14616d4}
    for pc,value in literals.items():
        assert im.disasm(pc,pc+4)[0]['literal']['u32']==f'0x{value:08x}'
    assert im.u32(0xc09df99c)==0xffffffff
    callers=im.branch_candidates([0x2f6130])['0x002f6130']
    assert [r['vma'] for r in callers]==['0x002f6a4c']
    cases={
        'matching_snapshot':branch(0x200,0x4,0),
        'r8_set':branch(0x200,0x4,1),
        'bit8_set':branch(0x300,0x4,0),
        'bit9_absent':branch(0x0,0x4,0),
        'bit20_set':branch(0x100200,0x4,0),
        'bit26_set':branch(0x4000200,0x4,0),
        'wrong_selector':branch(0x200,0x8,0),
        'fifo_full':branch(0x200,0x4,0,count=0x40),
    }
    assert [k for k,v in cases.items() if v.get('match')]==['matching_snapshot']
    result=dict(
        scope='Static A32 local startup-snapshot branch through 2f6810; not a runtime or physical-button proof.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,literals={f'0x{k:08x}':f'0x{v:08x}' for k,v in literals.items()},
        data_initializer_c09df99c='0xffffffff',direct_callers_2f6130=callers,
        selected_branch_cases=cases,
        windows={
            'task_entry':im.disasm(0x2f6a48,0x2f6a70),
            'snapshot_setup':im.disasm(0x2f6130,0x2f62e0),
            'selection':im.disasm(0x2f62e0,0x2f6380),
            'word_and_enqueue':im.disasm(0x2f6788,0x2f6820)+im.disasm(0x2f6f40,0x2f6f4c),
            'mmio_reader':im.disasm(0x2f6fd8,0x2f701c),
            'fifo_filter':im.disasm(0x2f6070,0x2f6130),
        },
        limitations=[
            'The source is a startup hardware register snapshot; no live physical-button, HTTP or BLE trigger is established.',
            'The branch model does not include other status cases, intervening callee side effects, or FIFO consumption timing.',
            'The exact hardware register values and object count are not observed on the camera.',
        ],
    )
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('conditional startup snapshot produces 01 01 80 54 when status/selector/r8/count gates align')


if __name__=='__main__':main()
