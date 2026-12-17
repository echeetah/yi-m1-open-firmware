#!/usr/bin/env python3
"""Bounded A32 PC-relative nearby-base alias search for selector gate 0xc09b4bbc."""
import json
import struct
from pathlib import Path

from trusted_image import Image, BASES

GATE = 0xc09b4bbc
WINDOW = 0x400


def is_store_at_delta(operands, reg, delta):
    wanted = f'[{reg}]' if delta == 0 else f'[{reg}, #{hex(delta)}]'
    return wanted in operands


def main():
    im = Image()
    blob = im.blobs['text']
    base = BASES['text']
    slots = {base+off: struct.unpack_from('<I',blob,off)[0]
             for off in range(0,len(blob)-3,4)
             if GATE-WINDOW <= struct.unpack_from('<I',blob,off)[0] <= GATE+WINDOW}
    xrefs = []
    candidates = []
    discarded_window_matches = []
    for off in range(0,len(blob)-3,4):
        word = struct.unpack_from('<I',blob,off)[0]
        if (word & 0x0e5f0000) != 0x041f0000:
            continue
        pc = base+off
        disp = word & 0xfff
        slot = pc+8+(disp if word & (1<<23) else -disp)
        if slot not in slots:
            continue
        source = im.disasm(pc,pc+4)[0]
        target = slots[slot]
        reg = source['operands'].split(',',1)[0]
        record = {'literal_slot':f'0x{slot:08x}', 'base_value':f'0x{target:08x}',
                  'delta_to_gate':GATE-target, 'load':source}
        xrefs.append(record)
        delta = GATE-target
        if abs(delta)>0x400:
            continue
        terminated_at = None
        for row in im.disasm(pc+4,min(pc+0xa0,base+len(blob))):
            # A later textual store is not reachable by fall-through after a
            # return. Keep it as a calibration of this bounded scan's limits.
            if row['mnemonic'] == 'mov' and row['operands'] == 'pc, lr':
                terminated_at = row
                continue
            if not row['mnemonic'].startswith('str'):
                continue
            ops = row['operands']
            # Candidate only: this window is not a CFG or register provenance proof.
            if is_store_at_delta(ops,reg,delta):
                match = {'load':source,'store':row,'base_value':f'0x{target:08x}',
                         'delta_to_gate':delta}
                if terminated_at is None:
                    candidates.append(match)
                else:
                    match['intervening_return'] = terminated_at
                    discarded_window_matches.append(match)
    assert len(slots)==22 and len(xrefs)==46
    # Positive calibration: adjacent scalar c09b4ba8 has a nearby store.
    assert is_store_at_delta(im.disasm(0xb2dc4,0xb2dc8)[0]['operands'],'r1',0)
    data = {'scope':'nearby exact aligned pointer literals in text within +/-0x400 of gate; PC-relative LDR xrefs; textual STR* same-register matching in following 0xa0 bytes only, without CFG/alias proof',
            'manifest_sha256_sections':{s['name']:s['output_sha256'] for s in im.manifest['sections']},
            'gate':f'0x{GATE:08x}',
            'literal_slots':[{'slot':f'0x{k:08x}','value':f'0x{v:08x}'} for k,v in sorted(slots.items())],
            'xrefs':xrefs,'candidate_local_stores_to_gate':candidates,
            'discarded_window_matches':discarded_window_matches,
            'positive_control_adjacent_store':im.disasm(0xb2dbc,0xb2dc8)}
    out=Path(__file__).resolve().parents[1]/'evidence/mode5-gate-near-aliases-176.json'
    out.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'evidence':str(out),'slots':len(slots),'xrefs':len(xrefs),
                      'local_store_candidates':len(candidates),
                      'discarded_window_matches':len(discarded_window_matches)}))


if __name__=='__main__':
    main()
