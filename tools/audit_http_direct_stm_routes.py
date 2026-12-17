#!/usr/bin/env python3
"""Read-only, SHA-bound audit of three HTTP handlers using direct STM output."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


def checked(im, address, mnemonic, operands):
    row = im.disasm(address, address + 4)[0]
    assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
    return row


def main():
    destination = Path(sys.argv[1])
    if destination.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    entries = []
    for index, name, handler, pointer in [
        (12, 'RCStartRemoteCtl', 0x155600, 0xc1514b10),
        (13, 'RCStopRemoteCtl', 0x155614, 0xc09c1cfc),
        (28, 'RCDoShooting', 0x155e0c, 0xc1514b4c),
    ]:
        pair = 0x6b86ac + 8*index
        assert im.string(im.u32(pair)) == name
        assert im.u32(pair+4) == handler
        entries.append(dict(index=index, name=name, handler=f'0x{handler:08x}',
                            output_pointer=f'0x{pointer:08x}', pair=im.span(pair,8)))

    anchors = [
        (0x155604,'ldr','r2, [pc, #0x488]'),
        (0x155608,'mov','r0, #0x13'),
        (0x15560c,'stm','ip, {r0, r2}'),
        (0x155610,'b','#0xf880'),
        (0x155618,'ldr','r2, [pc, #0x478]'),
        (0x15561c,'b','#0x155608'),
        (0x155e10,'ldr','r2, [pc, #0xc4]'),
        (0x155e14,'mov','r0, #0x22'),
        (0x155e18,'b','#0x15560c'),
        (0xf880,'mov','r0, #0'),
        (0xf884,'bx','lr'),
        (0x156938,'ldr','r0, [r5]'),
        (0x15693c,'cmp','r0, #0x12'),
        (0x156958,'ldr','r1, [r5, #4]'),
        (0x156960,'ldr','r1, [r1]'),
        (0x156964,'sub','r0, r0, #0x13'),
        (0x156968,'bl','#0x1623f8'),
        (0x16240c,'ldr','r1, [pc, #0x374]'),
        (0x162420,'ldr','r3, [sp, r4, lsl #2]'),
        (0x162428,'blx','r3'),
        (0x162758,'bl','#0x162e84'),
        (0x16275c,'bne','#0x1627f0'),
        (0x162764,'bl','#0x162eb4'),
        (0x162768,'bne','#0x1627b4'),
        (0x1627c4,'bl','#0x162430'),
        (0x1627f0,'cmp','r0, #1'),
        (0x1627f4,'bne','#0x162870'),
        (0x1627f8,'bl','#0x162edc'),
        (0x162820,'add','r2, sp, #0x14'),
        (0x162824,'bl','#0x162ec4'),
        (0x162b1c,'bl','#0x14e6c8'),
        (0x162b24,'bne','#0x162b38'),
        (0x162b30,'bl','#0x1510a0'),
        (0x162b38,'bl','#0x163398'),
        (0x162eb8,'bl','#0x14e6c8'),
        (0x162ebc,'cmp','r0, #1'),
        (0x162ed4,'bl','#0x14deec'),
        (0x162ee0,'bl','#0x14e6c8'),
        (0x162ee4,'cmp','r0, #0'),
        (0x162444,'bl','#0x15ddb8'),
        (0x162460,'bl','#0x185bd4'),
        (0x185bd4,'ldr','r0, [pc, #0x6c0]'),
        (0x185bd8,'ldr','r2, [r0, #0x444]'),
        (0x185bdc,'ldr','r0, [pc, #0x6bc]'),
        (0x185be0,'mov','r1, #0'),
        (0x185be4,'b','#0x14911c'),
        (0x3fefdc,'mov','r4, r0'),
        (0x3fefe0,'mov','r5, r1'),
        (0x149124,'mov','r6, r2'),
        (0x14912c,'bl','#0x3fefdc'),
        (0x14913c,'bl','#0x1491ec'),
        (0x149140,'mov','r2, r6'),
        (0x149144,'mov','r0, r4'),
        (0x149148,'stm','sp, {r0, r1, r2, r3, r5}'),
        (0x14914c,'bl','#0x1491dc'),
        (0x1491ec,'mov','r3, #0'),
        (0x1491f0,'mov','r1, r3'),
        (0x1491e4,'bl','#0x14b4b0'),
        (0x14b4b8,'ldr','r1, [r0, #4]'),
        (0x14b4c0,'str','r1, [r2, #4]'),
        (0x14b4d8,'bl','#0x163554'),
        (0x14b4e0,'ldr','r2, [r0, #8]'),
        (0x14b4e4,'stmib','sp, {r1, r2}'),
        (0x14b4e8,'strb','r3, [sp, #0xc]'),
        (0x14b4ec,'add','r0, sp, #4'),
        (0x14b4f0,'bl','#0x56980'),
        (0x163554,'ldr','r1, [r0]'),
        (0x163558,'cmp','r1, #0'),
        (0x5699c,'ldr','r0, [pc, #0x970]'),
        (0x569a0,'ldr','r1, [r5]'),
        (0x569a4,'str','r1, [r0]'),
        (0x569a8,'ldr','r1, [r5, #4]'),
        (0x569ac,'str','r1, [r0, #4]'),
        (0x569b0,'ldrb','r1, [r5, #8]'),
        (0x569b4,'strb','r1, [r0, #8]'),
        (0x5a4a0,'ldr','r5, [pc, #-0x140]'),
        (0x5a4a4,'bl','#0x3d1f3c'),
        (0x5a4ac,'ldr','r0, [r5, #4]'),
        (0x5a4b4,'blx','r4'),
        (0x5a4c0,'ldrb','r1, [r5, #8]'),
        (0x5a4d4,'streq','r0, [r5]'),
        (0x3d1f3c,'ldr','r4, [r5]'),
        (0x185bbc,'bl','#0x14d878'),
        (0x185bc4,'bl','#0x148fe0'),
        (0x185bc8,'bl','#0x14d720'),
        (0x185bd0,'b','#0x12abec'),
        (0x12abec,'mov','r1, #0xe5'),
        (0x12abf0,'bl','#0x14d720'),
        (0x12abf8,'b','#0x14d88c'),
    ]
    verified = [checked(im, *a) for a in anchors]
    assert [im.u32(0x833044+4*i) for i in [0,15]] == [0x162750,0x162b18]
    for address, value in [(0x155604,0xc1514b10),(0x155618,0xc09c1cfc),
                           (0x155e10,0xc1514b4c),(0x16240c,0x833044),
                           (0x185bd4,0xc09ccc58),(0x185bdc,0x185bb8),
                           (0x14b4b4,0xc15149dc),(0x5699c,0xc1417dcc),
                           (0x5a4a0,0xc1417dcc)]:
        assert im.disasm(address,address+4)[0]['literal']['u32'] == f'0x{value:08x}'

    windows = {
        'start_stop_handlers': im.disasm(0x155600,0x155620),
        'shoot_handler': im.disasm(0x155e0c,0x155e1c),
        'generic_type_dispatch': im.disasm(0x156938,0x15696c),
        'case_lookup': im.disasm(0x1623f8,0x162430),
        'case_13_head': im.disasm(0x162750,0x162784),
        'case_13_tail': im.disasm(0x1627ac,0x162880),
        'case_22': im.disasm(0x162b18,0x162b40),
        'case_13_helpers': im.disasm(0x162e84,0x162eec),
        'case_13_subpath': im.disasm(0x162430,0x162474),
        'descriptor_neighbor': im.disasm(0x185bd4,0x185be8),
        'event_builder': im.disasm(0x14911c,0x149154),
        'event_copier': im.disasm(0x14b4b0,0x14b500),
        'event_builder_register_helpers': im.disasm(0x3fefdc,0x3fefe8)+im.disasm(0x1491dc,0x1491f8),
        'event_nonzero_gate': im.disasm(0x163554,0x163560),
        'callback_record_writer': im.disasm(0x56980,0x569bc),
        'callback_record_consumer': im.disasm(0x5a480,0x5a550),
        'registered_callback': im.disasm(0x185bb8,0x185bd4),
        'registered_callback_tail': im.disasm(0x12abec,0x12abfc),
    }
    payload = dict(
        scope='Three exact HTTP table entries that write {type,pointer} through STM, plus bounded case and descriptor-neighbor first-hop evidence.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        entries=entries, verified_anchors=verified,
        dispatch_slots=[dict(type='0x13',index=0,target='0x00162750',
                             table_word=im.span(0x833044,4)),
                        dict(type='0x22',index=15,target='0x00162b18',
                             table_word=im.span(0x833044+15*4,4))],
        windows=windows,
        local_value_flow=dict(input_callback='0x00185bb8', input_argument='[c09ccc58+0x444]',
                              builder_words=['0x00185bb8','0','[c09ccc58+0x444]','0','0'],
                              conditional_record='[c1417dcc]={0x00185bb8,[c09ccc58+0x444],byte 0}',
                              condition='case 0 branch reaches 0x185bd4; 0x163554 sees nonzero first word; 0x56980 reaches its stores; ordinary callee-saved ABI'),
        limitations=[
            'HTTP request success, pointer contents, manager state and function reachability remain runtime conditions.',
            'The 0x185bd4 path reads descriptor-adjacent offset +0x444 and can register callback 0x185bb8 at c1417dcc; it does not by itself identify GUI event +8 or callback +0x414.',
            'A later 0x5a480(0) may execute the registered callback, then normally clear its slot for byte 0, subject to backup promotion and concurrent writers; invocation timing is not established.',
            'Only exact listed paths and local windows are classified; transitive side effects and indirect branches are not excluded.',
            'Case 0 contains an inline non-code pool 0x162784..0x1627a8; it is excluded from instruction claims.',
        ],
    )
    destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(json.dumps(payload,ensure_ascii=False,indent=2)+'\n')
    print('3 STM HTTP entries; 2 case slots; descriptor-neighbor path anchored')


if __name__ == '__main__': main()
