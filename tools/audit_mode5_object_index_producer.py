#!/usr/bin/env python3
"""Trace the 0x16c index field from two constructors into five consumers."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2d6820, 'movne', 'r5, #1'),
    (0x2d682c, 'moveq', 'r5, #0'),
    (0x2d6e7c, 'mov', 'r0, r5'),
    (0x2d6e80, 'bl', '#0x2e0864'),
    (0x2d7ab0, 'movne', 'r5, #1'),
    (0x2d7abc, 'moveq', 'r5, #0'),
    (0x2d81f0, 'mov', 'r0, r5'),
    (0x2d81f4, 'bl', '#0x2e0864'),
    (0x2d82b4, 'mov', 'r0, r5'),
    (0x2d82b8, 'bl', '#0x2e0864'),
    (0x2d7cec, 'mov', 'r0, r5'),
    (0x2d7cf0, 'bl', '#0x2e1a08'),
    (0x2d858c, 'movne', 'r7, #1'),
    (0x2d8598, 'moveq', 'r7, #0'),
    (0x2d86f4, 'mov', 'r0, r7'),
    (0x2d86f8, 'bl', '#0x2e1a08'),
    (0x2e087c, 'mov', 'r6, r0'),
    (0x2e0b44, 'mov', 'r0, #0x27c'),
    (0x2e0b48, 'mul', 'r8, r6, r0'),
    (0x2e0b60, 'mov', 'r0, r6'),
    (0x2e0b68, 'bl', '#0x2de818'),
    (0x2e0b70, 'add', 'r0, r8, r1'),
    (0x2e0b74, 'bl', '#0x284038'),
    (0x2e1a10, 'movs', 'r6, r0'),
    (0x2e1ba8, 'mla', 'r4, r6, r0, r1'),
    (0x2e1bc8, 'mov', 'r0, r6'),
    (0x2e1bd0, 'bl', '#0x2de818'),
    (0x2e1d24, 'mov', 'r0, r4'),
    (0x2e1d28, 'bl', '#0x284038'),
    (0x2de820, 'mov', 'r7, r0'),
    (0x2de82c, 'mov', 'r0, #0x27c'),
    (0x2de830, 'mla', 'r5, r7, r0, r1'),
    (0x2de8b4, 'str', 'r7, [r5, #0x16c]'),
    (0x284040, 'mov', 'r4, r0'),
    (0x284048, 'ldr', 'r0, [r4, #0x16c]'),
    (0x2851e8, 'ldr', 'r1, [r4, #0x16c]'),
    (0x285fd0, 'ldr', 'r1, [r4, #0x16c]'),
    (0x286208, 'ldr', 'r1, [r4, #0x16c]'),
    (0x286b90, 'ldr', 'r1, [r4, #0x16c]'),
    (0x286dec, 'ldr', 'r1, [r4, #0x16c]'),
]


def defs(im, a, b, reg):
    return [x for x in im.disasm(a, b) if x['operands'].startswith(reg+',') and
            x['mnemonic'] not in ('cmp', 'tst', 'str')]


def main():
    out=Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im=Image()
    anchors=[]
    for a,m,o in ANCHORS:
        row=im.disasm(a,a+4)[0]
        assert (row['mnemonic'],row['operands'])==(m,o),row
        anchors.append(row)
    for a in (0x2de828,0x2e0b4c,0x2e0b6c,0x2e1ba0):
        assert im.disasm(a,a+4)[0]['literal']['u32']=='0xc145d7d0'
    assert [x['vma'] for x in im.branch_candidates([0x2de818])['0x002de818']]==[
        '0x002e0b68','0x002e1bd0']
    assert [x['vma'] for x in im.branch_candidates([0x284038])['0x00284038']]==[
        '0x002e0b74','0x002e1d28']
    parent_defs={
        '0x2d67cc_to_0x2d6e80':defs(im,0x2d67cc,0x2d6e84,'r5'),
        '0x2d7a68_to_0x2d82b8':defs(im,0x2d7a68,0x2d82bc,'r5'),
        '0x2d8544_to_0x2d86f8':defs(im,0x2d8544,0x2d86fc,'r7'),
    }
    assert [[x['vma'] for x in v] for v in parent_defs.values()]==[
        ['0x002d6820','0x002d682c'],
        ['0x002d7ab0','0x002d7abc'],
        ['0x002d858c','0x002d8598']]
    constructor_r5_defs=defs(im,0x2de818,0x2de8b8,'r5')
    constructor_r7_defs=defs(im,0x2de818,0x2de8b8,'r7')
    assert [x['vma'] for x in constructor_r5_defs]==['0x002de830']
    assert [x['vma'] for x in constructor_r7_defs]==['0x002de820']
    assert [x['vma'] for x in defs(im,0x2e0864,0x2e0b68,'r6')]==['0x002e087c']
    assert [x['vma'] for x in defs(im,0x2e1a08,0x2e1bd0,'r6')]==['0x002e1a10']
    assert [x['vma'] for x in defs(im,0x2e0b44,0x2e0b74,'r8')]==['0x002e0b48']
    assert [x['vma'] for x in defs(im,0x2e1ba8,0x2e1d28,'r4')]==['0x002e1ba8']
    assert [x['vma'] for x in defs(im,0x284038,0x286df8,'r4')]==['0x00284040']
    consumers=[0x2851f0,0x285fd8,0x286210,0x286b98,0x286df4]
    old=json.loads((Path(__file__).resolve().parents[1]/'evidence/mode5-remaining-direct-indices-233.json').read_text())
    assert {f'0x{x:08x}' for x in consumers}<=set(old['remaining_direct_callers'])
    direct_field_stores=[x for x in im.disasm(0x284038,0x286df8) if
                         x['mnemonic'].startswith('str') and '[r4, #0x16c]' in x['operands']]
    assert not direct_field_stores
    intervening_calls=[x for x in im.disasm(0x2de8b8,0x2deb00)
                       if x['mnemonic'] in ('bl','blx')]
    assert len(intervening_calls)>10
    evidence={
        'scope':'Producer of object index field +0x16c at c145d7d0+0x27c*index',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256':sha(Path(__file__).read_bytes()),
        'predecessor_233_sha256':sha((Path(__file__).resolve().parents[1]/'evidence/mode5-remaining-direct-indices-233.json').read_bytes()),
        'anchors':anchors,
        'bounded_parent_index_definitions':parent_defs,
        'constructor_r5_definitions_before_field_store':constructor_r5_defs,
        'constructor_r7_definitions_before_field_store':constructor_r7_defs,
        'producer_direct_callers':im.branch_candidates([0x2de818]),
        'consumer_direct_callers':im.branch_candidates([0x284038]),
        'shared_array_base':'0xc145d7d0',
        'object_stride':'0x27c',
        'producer_field_offset':'0x16c',
        'five_consumer_callsites':[f'0x{x:08x}' for x in consumers],
        'direct_field_stores_in_consumer_before_last_call':direct_field_stores,
        'sample_intervening_callees_after_producer_store':intervening_calls,
        'bounded_direct_callers_total_unchanged':28,
        'limits':[
            'Constructor value 0/1 is proven on its five named direct parent calls, but field preservation to all five consumers is not.',
            'Other writers or aliases of the object field and side effects of intervening callees are not excluded.',
            'Indirect/Thumb entries and runtime mutations are outside this direct A32 census.',
            'No firmware or camera code was executed.'
        ]
    }
    out.write_text(json.dumps(evidence,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'evidence':str(out),'constructor_parent_calls':5,'consumer_sites':5}))


if __name__=='__main__':
    main()
