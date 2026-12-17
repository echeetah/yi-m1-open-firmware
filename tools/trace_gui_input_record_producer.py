#!/usr/bin/env python3
"""Static producer trace for GUI input record byte +4; never runs firmware."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha

if len(sys.argv) != 2:
    raise SystemExit('usage: trace_gui_input_record_producer.py OUTPUT.json')
out = Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im = Image()

def row(a):
    return im.disasm(a,a+4)[0]

def anchor(a,mnemonic,operands=None):
    r = row(a)
    assert r['mnemonic'] == mnemonic, (hex(a),r)
    if operands is not None:
        assert r['operands'] == operands, (hex(a),r)
    return r

# Producer: index in r0 -> switch table at eda0c, preserving r0 through 311b90.
anchor(0x311b90,'mov','r5, r2')
anchor(0x311b94,'mov','r4, r0')
anchor(0x311b98,'mov','pc, lr')
anchor(0xed9f4,'bl','#0x311b90')
anchor(0xeda04,'ldrb','r1, [r1, r0]')
anchor(0xeda08,'add','pc, pc, r1, lsl #2')
switch_bytes = im.read(0xeda0c,0x16)
switch = [{'index':i,'offset':b,'target':f'0x{0xeda10+4*b:08x}'}
          for i,b in enumerate(switch_bytes)]
assert switch[0]['target']=='0x000eda54'
assert switch[1]['target']==switch[14]['target']=='0x000edaec'
assert switch[3]['target']=='0x000edb7c'  # positive control: default exit

# Constructors: their strb targets are exactly pointer+4 at edac0/edb58.
anchor(0xeda5c,'mov','r0, #0')
anchor(0xeda60,'strb','r0, [sp, #4]')
anchor(0xedac0,'mov','r0, sp')
anchor(0xedac4,'bl','#0xed758')
anchor(0xedaf0,'mov','r4, #1')
anchor(0xedb44,'strb','r4, [sp, #0x20]')
anchor(0xedb58,'add','r0, sp, #0x1c')
anchor(0xedb5c,'bl','#0xed758')

# Ring copy and consumer use the same base c1421614 and a 28-byte stride.
anchor(0xed7b4,'mov','r2, #0x1c')
anchor(0xed760,'ldrb','r0, [r4, #4]')
anchor(0xed7a4,'bl','#0xed6dc')
anchor(0xed7d8,'add','r0, r0, r3, lsl #2')
anchor(0xed7dc,'bl','#0x18cbb4')
anchor(0xedcf8,'rsb','r1, r0, r0, lsl #3')
anchor(0xedcfc,'add','fp, r3, r1, lsl #2')
anchor(0xedd18,'mov','r0, fp')
anchor(0xedd1c,'bl','#0xed8a4')
anchor(0xed8c0,'ldrb','r2, [r4, #4]')
anchor(0xed8c4,'cmp','r1, r2')
assert row(0xed7d4)['literal']['u32']=='0xc1421614'
assert row(0xed7d0)['literal']['u32']=='0xc1420f14'
assert row(0xedcf4)['literal']['u32']=='0xc1421614'
assert 0xc1421614-0xc1420f14 == 0x40*0x1c
anchor(0x18cc04,'ldrb','ip, [r1], #1')
anchor(0x18cc18,'strb','ip, [r3], #1')

# Source classifier: edb80 -> ed570 -> ed9e8. For source halfword 0/1,
# rodata table returns 0/1. This is not a physical-button attribution.
anchor(0xedc50,'ldrsh','r5, [sp, #0x18]')
anchor(0xedc58,'mov','r0, r5')
anchor(0xedc5c,'bl','#0xed570')
anchor(0xedc60,'mov','sl, r0')
anchor(0xedc98,'mov','r0, sl')
anchor(0xedcac,'bl','#0xed9e8')
class_bytes = im.read(0x54b068,3)
assert class_bytes == bytes([0,1,2])
class_switch_bytes = im.read(0xed58c,0x13)
class_switch = [{'input':i,'target':f'0x{0xed590+4*b:08x}'}
                for i,b in enumerate(class_switch_bytes)]
assert [r['target'] for r in class_switch[:3]] == ['0x000ed5a0']*3
assert row(0xed5a0)['literal']['u32']=='0x0054b068'
assert im.read(0xc09b5750,16) == bytes.fromhex(
    '00000000d000040001000000d1000400')

refs = im.branch_candidates([0xed758,0xed8a4,0xed9e8])
assert [int(r['vma'],16) for r in refs['0x000ed758']] == [
    0xeda38,0xedac4,0xedae8,0xedb5c]
assert [int(r['vma'],16) for r in refs['0x000ed8a4']] == [0xedd1c]
assert [int(r['vma'],16) for r in refs['0x000ed9e8']] == [0xedcac]

windows = {
    'classifier_entry': (0xed570,0xed59c),
    'classifier_table_read': (0xed68c,0xed69c),
    'event_classifier_caller': (0xedc50,0xedcb0),
    'producer_switch_and_zero': (0xed9e8,0xedacc),
    'producer_one': (0xedaec,0xedb68),
    'ring_enqueue': (0xed758,0xed80c),
    'ring_consumer': (0xedcf0,0xedd20),
    'byte_match': (0xed8a4,0xed8d0),
    'copy_semantics': (0x18cbb4,0x18cc1c),
}
obj = {
    'scope': 'static A32 direct-call and byte-writer trace in canonical sections; queue gates and runtime contents remain conditional',
    'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
    'producer_switch_bytes': switch_bytes.hex(),
    'producer_switch': switch,
    'classifier_table_first_three': class_bytes.hex(),
    'classifier_switch_bytes': class_switch_bytes.hex(),
    'classifier_switch': class_switch,
    'direct_refs': refs,
    'anchors': [row(a) for a in [0x311b90,0x311b94,0x311b98,0xed9f4,
        0xeda04,0xeda08,0xeda5c,0xeda60,0xedac0,0xedac4,0xedaf0,
        0xedb44,0xedb58,0xedb5c,0xed7b4,0xed760,0xed7a4,
        0xed7d0,0xed7d4,0xed7d8,0xed7dc,
        0xedcf8,0xedcfc,0xedd18,0xedd1c,0xed8c0,0xed8c4,
        0xedc50,0xedc58,0xedc5c,0xedc60,0xedc98,0xedcac]],
    'windows': {k:im.disasm(*v) for k,v in windows.items()},
    'gui_code_rows': [im.span(0xc09b5750,8),im.span(0xc09b5758,8)],
}
out.parent.mkdir(parents=True,exist_ok=True)
out.write_text(json.dumps(obj,indent=2)+'\n')
print('source codes',list(class_bytes),'producer cases',len(switch))
