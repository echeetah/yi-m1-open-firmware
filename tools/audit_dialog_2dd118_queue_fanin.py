#!/usr/bin/env python3
"""Read-only two-level direct-call fan-in for the 0x2dd190 pointer argument."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


CALLERS={
    0x2d9964:[0x2d62f4],
    0x2e0864:[0x2d6e80,0x2d81f4,0x2d82b8],
    0x2e10c4:[0x2d5e0c,0x2d64f4],
    0x2e137c:[0x2d6a3c,0x2d7394],
    0x2e1a08:[0x2d7cf0,0x2d86f8],
    0x2d6270:[0x2d5d2c,0x2d6120],
    0x2d9018:[0x2d5d5c,0x2d6464],
    0x2d90a8:[0x2d68f8,0x2d721c],
    0x2d913c:[0x2d7bf4,0x2d869c],
}
ANCHORS={
    # Three queue-output helpers and their six saved handle initializers.
    0x2d9018:'push',0x2d9038:'bl',0x2d9068:'str',
    0x2d90a8:'push',0x2d90c8:'bl',0x2d90f8:'str',
    0x2d913c:'push',0x2d9160:'bl',0x2d9190:'str',
    # 2d6270 -> 2d9964; the first caller passes the zero-initialized slot.
    0x2d5c80:'str',0x2d5d28:'ldr',0x2d5d2c:'bl',
    0x2d5d5c:'bl',0x2d611c:'ldr',0x2d6120:'bl',
    0x2d6288:'mov',0x2d62f0:'movs',0x2d62f4:'blne',
    0x2d9968:'mov',0x2d9988:'mov',0x2d9994:'bl',
    # 2e0864 three direct callers.
    0x2d68f0:'add',0x2d68f8:'bl',0x2d6d8c:'ldr',0x2d6e78:'mov',0x2d6e80:'bl',
    0x2d7bec:'add',0x2d7bf4:'bl',0x2d7d08:'ldr',0x2d7d10:'str',
    0x2d7dc8:'ldr',0x2d7dd0:'str',0x2d80c4:'ldr',
    0x2d81ec:'mov',0x2d81f4:'bl',0x2d82b0:'mov',0x2d82b8:'bl',
    0x2e086c:'mov',0x2e0b28:'mov',0x2e0b34:'bl',
    # 2e10c4 and 2e137c direct callers.
    0x2d5e04:'ldr',0x2d5e0c:'bl',0x2d64ec:'ldr',0x2d64f4:'bl',
    0x2e10c8:'mov',0x2e10d4:'bl',
    0x2d7214:'add',0x2d721c:'bl',0x2d6a34:'ldr',0x2d6a3c:'bl',
    0x2d738c:'ldr',0x2d7394:'bl',0x2e1388:'mov',
    0x2e1444:'bl',0x2e1734:'bl',
    # 2e1a08 direct callers.
    0x2d7ce8:'ldr',0x2d7cf0:'bl',0x2d8694:'add',0x2d869c:'bl',
    0x2d86e4:'ldr',0x2d86f8:'bl',0x2e1a14:'mov',0x2e1a38:'bl',
}
STABLE_SP=[(0x2d5d5c,0x2d6124),(0x2d68f8,0x2d6e84),
           (0x2d721c,0x2d7398),(0x2d7bf4,0x2d82bc),
           (0x2d869c,0x2d86fc)]


def one(im,a):return im.disasm(a,a+4)[0]


def main():
    target=Path(sys.argv[1])
    if target.exists():raise SystemExit('refusing to replace evidence')
    im=Image()
    fanin=im.branch_candidates(CALLERS.keys())
    for target_pc,sites in CALLERS.items():
        observed=[int(x['vma'],16) for x in fanin[f'0x{target_pc:08x}']]
        assert observed==sites,(hex(target_pc),observed)
    rows=[]
    for pc,m in ANCHORS.items():
        ins=one(im,pc)
        assert ins['mnemonic']==m,(hex(pc),ins)
        rows.append(ins)
    for a in (0xc09d9a38,0xc09d9a84,0xc09d9a58,
              0xc09d9a88,0xc09d9a5c,0xc09d9a8c):
        assert im.u32(a)==0xffffffff
    assert one(im,0x2d7d10)['operands']=='r1, [r4, #0x20]'
    assert one(im,0x2d7dc8)['operands']=='r1, [r4, #0x20]'
    assert one(im,0x2d7dd0)['operands']=='r1, [sp, #0xc]'
    assert one(im,0x2d62f4)['operands']=='#0x2d9964'
    assert one(im,0x2d5c80)['operands']=='r6, [sp, #8]'
    stable=[]
    for a,b in STABLE_SP:
        bad=[x for x in im.disasm(a,b) if x['mnemonic'].startswith(('push','pop'))
             or x['operands'].startswith('sp,')]
        assert not bad,(hex(a),bad)
        stable.append({'start':f'0x{a:08x}','end':f'0x{b:08x}',
                       'direct_sp_adjustments_or_push_pop':0})
    result={
        'scope':'Two-level direct A32 call fan-in and local stack/field source anchors for six incoming-pointer writer routes. Intervening helper side effects, indirect callers and queue payload producer remain open.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'direct_branch_candidates':fanin,
        'anchors':rows,
        'queue_handle_initializers':[im.span(a,4) for a in
          (0xc09d9a38,0xc09d9a84,0xc09d9a58,0xc09d9a88,0xc09d9a5c,0xc09d9a8c)],
        'stable_stack_ranges':stable,
        'windows':{
            'first_incoming_route':im.disasm(0x2d6270,0x2d62f8)+im.disasm(0x2d9964,0x2d9998),
            'first_queue_branch':im.disasm(0x2d5d20,0x2d5d68)+im.disasm(0x2d610c,0x2d6124),
            'second_incoming_routes':im.disasm(0x2d6d80,0x2d6e84)+im.disasm(0x2d80bc,0x2d80d0)+
                                     im.disasm(0x2d81e8,0x2d81f8)+im.disasm(0x2d82ac,0x2d82bc),
            'temporary_field_20':im.disasm(0x2d7ce8,0x2d7d1c)+im.disasm(0x2d7db4,0x2d7dd8),
            'other_incoming_routes':im.disasm(0x2d5e00,0x2d5e10)+im.disasm(0x2d64e8,0x2d64f8)+
                                    im.disasm(0x2d6a30,0x2d6a40)+im.disasm(0x2d7388,0x2d7398)+
                                    im.disasm(0x2d7ce8,0x2d7cf4)+im.disasm(0x2d86e4,0x2d86fc),
            'queue_helper_variants':im.disasm(0x2d90a8,0x2d9100)+im.disasm(0x2d913c,0x2d9198),
        },
    }
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(CALLERS)} callee entries, {sum(map(len,CALLERS.values()))} direct edges, '
          f'{len(rows)} exact anchors, six invalid saved handle initializers')


if __name__=='__main__':main()
