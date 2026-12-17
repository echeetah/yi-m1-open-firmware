#!/usr/bin/env python3
"""Bounded static code-flow audit for five GUI handlers and 0x400d0/1."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha

if len(sys.argv) != 2:
    raise SystemExit('usage: trace_gui_handlers_400d.py OUTPUT.json')
out=Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im=Image()

def row(a): return im.disasm(a,a+4)[0]
def check(a,mnemonic,operands=None):
    x=row(a)
    assert x['mnemonic']==mnemonic,(hex(a),x)
    if operands is not None: assert x['operands']==operands,(hex(a),x)
    return x

call_sites=[(0x14e488,0x15de3c),(0x14e490,0x14f47c),
            (0x14e498,0x150064),(0x14e4a0,0x150aa0),
            (0x14e4a8,0x161ff4)]
check(0x192c5c,'ldr','r0, [r4]')
check(0x14e3b4,'bl','#0x192c58')
check(0x14e3bc,'str','r0, [sp, #0x34]')
check(0x14e424,'bl','#0x14df54')
check(0x14df6c,'ldr','r0, [r5]')
check(0x14df7c,'bl','#0x14e510')
check(0x14e514,'strb','r1, [r2]')
check(0x14e518,'mov','pc, lr')
check(0x14e3a4,'add','sp, sp, #0x70')
check(0x14e3a8,'pop','{r4, r5, pc}')
assert row(0x14e428)['literal']['u32']=='0x00010030'
assert row(0x14e468)['literal']['u32']=='0x00010066'
for a in (0x14e43c,0x14e448,0x14e454,0x14e460):
    check(a,'bls','#0x14e474')
check(0x14e470,'bne','#0x14e47c')
for caller,target in call_sites:
    assert row(caller)['operands']==f'#0x{target:x}'
    assert row(caller-4)['operands']=='r0, sp, #0x34'
check(0x14dffc,'blo','#0x14e3a4')
check(0x14e2a8,'str','r0, [r5]')  # positive control: a real code writer exists
check(0x14e4b0,'bl','#0x14dd5c')
check(0x14dec8,'mov','r5, r0')
check(0x14de2c,'ldr','r0, [r5]')
check(0x14de30,'str','r0, [sp, #0x28]')
check(0x14de40,'add','r1, sp, #0x20')
check(0x14de44,'blx','r2')

# Handler 1: argument pointer is consumed by a single load before the
# non-0x10020 branch; no explicit write through that pointer in this body.
check(0x15de40,'ldr','r0, [r0]')
check(0x15de44,'ldr','r1, [pc, #0xc8]')
assert row(0x15de44)['literal']['u32']=='0x00010020'
check(0x15de4c,'beq','#0x15de9c')
check(0x15de50,'bl','#0x370d28')
check(0x370d28,'cmp','r0, #1')
check(0x370d2c,'popne','{r4, pc}')

# Handler 2: both codes take the unsigned-high branch and then underflow
# when subtracting 0x000f00cf, reaching poplo without a call or a store.
check(0x14f494,'bhs','#0x14f4bc')
check(0x14f4c8,'ldr','r0, [pc, #0x1c8]')
assert row(0x14f4c8)['literal']['u32']=='0x000f00cf'
check(0x14f4d0,'poplo','{r0, r4, r5, r6, pc}')

# Handler 3: neither of the two special values matches. It jumps straight
# to a stack epilogue, before any BL in the body.
check(0x150070,'ldr','r2, [pc, #0x270]')
assert row(0x150070)['literal']['u32']=='0x00010020'
check(0x150084,'ldr','r2, [pc, #0x260]')
assert row(0x150084)['literal']['u32']=='0x001f00e1'
check(0x15008c,'bne','#0x150818')
check(0x150818,'add','sp, sp, #0xc4')
check(0x15081c,'pop','{r4, r5, r6, r7, sl, fp, pc}')

# Handler 4: first helper replaces r0 with a manager pointer, second only
# reads manager state. The event pointer stays in r4; the other call sees
# a code delta and not the pointer.
check(0x150aa4,'mov','r4, r0')
check(0x150aa8,'bl','#0x1497ec')
check(0x1497ec,'ldr','r0, [pc, #0x5bc]')
check(0x1497f0,'bx','lr')
check(0x150aac,'bl','#0x150bc0')
check(0x150ab4,'ldr','r1, [r4]')
check(0x150abc,'subs','r1, r1, r0')
check(0x150ac4,'bl','#0x370504')
check(0x150ac8,'bleq','#0x14e7c4')
check(0x370504,'cmp','r1, #1')
check(0x37050c,'mov','pc, lr')
assert row(0x150ab8)['literal']['u32']=='0x00010090'

# Handler 5: prefix saves the pointer, queries a global word, then tests
# a series of small-code cases. Both 0x400d0/1 miss them and tail-return.
check(0x1623a8,'mov','r5, r0')
check(0x14e770,'mov','r2, #8')
check(0x14e774,'b','#0x14e69c')
check(0x14e69c,'ldr','r1, [pc, #0x654]')
check(0x14e6a0,'ldr','r0, [r1, r2]')
check(0x1620a4,'b','#0x162260')
check(0x162028,'bhi','#0x162048')
check(0x162260,'b','#0xe600')
check(0xe600,'add','sp, sp, #0x1c')
check(0xe604,'pop','{r4, r5, r6, r7, pc}')

calculations=[]
for code in [0x400d0,0x400d1]:
    converter_steps=[]
    residue=code
    for n in (0x10,0x49,9,0xffbe,0x40,1,0xf,1,0x1f,1,0xf,1,0x1001f):
        residue-=n
        converter_steps.append(residue)
    assert all(v>0 for v in converter_steps)
    assert residue<0x60020
    filter_steps=[]
    filtered=code
    for n in (0x10030,3,0xd,2,0xe,1,3,2,5):
        filtered-=n
        filter_steps.append(filtered)
    assert all(v>0 for v in filter_steps)
    assert filtered!=0x10066
    h2base=code-0x10020
    h2last=h2base-1-0xf00cf
    h3v=code-0x10020-1
    h4v=code-0x10090
    h5steps=[code-0x2c]
    for n in [4,0x2a,2,3,3,0x1000f]:
        h5steps.append(h5steps[-1]-n)
    h5v=h5steps[-1]
    facts=dict(code=f'0x{code:08x}',
               converter_residue_before_0x60020=f'0x{residue:08x}',
               converter_early_return=(residue<0x60020),
               filter_residue=f'0x{filtered:08x}',
               filter_bypasses_special_calls=(filtered!=0x10066),
               handler1_delta=f'0x{h2base:08x}',
               handler1_thunk_early_return=(h2base!=1),
               handler2_base=f'0x{h2base:08x}',
               handler2_underflows_0xf00cf=(h2last<0),
               handler3_after_two_subtractions=f'0x{h3v:08x}',
               handler3_misses_special=(h3v!=0x1f00e1 and h3v!=0),
               handler4_delta=f'0x{h4v:08x}',
               handler4_misses_0x10090=(h4v!=0),
               handler4_thunk_skips_conditional_call=(h4v!=1),
               handler5_large_code_reaches_common_suffix=(code-0x5a>2),
               handler5_intermediate=[f'0x{x:08x}' for x in h5steps],
               handler5_no_early_branch=all(x>2 for x in h5steps[:-1]),
               handler5_after_subtractions=f'0x{h5v:08x}',
               handler5_misses_0x7006f=(h5v!=0x7006f))
    assert facts['handler2_underflows_0xf00cf']
    assert facts['handler1_thunk_early_return']
    assert facts['handler3_misses_special']
    assert facts['handler4_misses_0x10090']
    assert facts['handler4_thunk_skips_conditional_call']
    assert facts['handler5_large_code_reaches_common_suffix']
    assert facts['handler5_no_early_branch']
    assert facts['handler5_misses_0x7006f']
    calculations.append(facts)

windows={
    'input_code_load':(0x192c58,0x192c64),
    'constructor_entry':(0x14e3ac,0x14e3cc),
    'converter_decision':(0x14df54,0x14e010),
    'converter_global_write':(0x14e510,0x14e51c),
    'converter_return':(0x14e3a4,0x14e3ac),
    'post_converter_filter':(0x14e424,0x14e47c),
    'call_chain':(0x14e47c,0x14e4b4),
    'known_code_writer_control':(0x14e2a0,0x14e2ac),
    'handler1_full':(0x15de3c,0x15ded8),
    'handler1_return_thunk':(0x370d28,0x370d34),
    'handler2_decision':(0x14f47c,0x14f4e8),
    'handler3_decision':(0x150064,0x150094),
    'handler3_return':(0x150818,0x150820),
    'handler4_full':(0x150aa0,0x150ad0),
    'handler4_return_thunk':(0x370504,0x370510),
    'handler4_helpers':(0x1497ec,0x1497f4),
    'handler4_state_reader':(0x150bc0,0x150be4),
    'handler5_entry':(0x161ff4,0x162050),
    'handler5_decision':(0x162048,0x1620a8),
    'handler5_helpers':(0x1623a4,0x1623b0),
    'handler5_global_reader':(0x14e69c,0x14e6a8),
    'handler5_return':(0x16225c,0x162264),
    'shared_epilogue':(0xe600,0xe608),
    'gui_event_constructor':(0x14dd5c,0x14de4c),
    'gui_event_code_load':(0x14dec8,0x14ded4),
}
obj=dict(scope='static direct-pointer and constant-branch audit for two codes; indirect/global aliases not excluded',
         manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
         call_sites=[row(a) for a,_ in call_sites],
         calculations=calculations,
         windows={k:im.disasm(*v) for k,v in windows.items()})
out.parent.mkdir(parents=True,exist_ok=True)
out.write_text(json.dumps(obj,indent=2)+'\n')
print('handlers',len(call_sites),'codes',len(calculations))
