#!/usr/bin/env python3
"""Bounded static audit of two four-message index-a0 sequences at 0xf1e34/9c."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0xf1df4: ('bl', '#0x355624'),
    0xf1df8: ('cmp', 'r0, #1'),
    0xf1dfc: ('bne', '#0xf1e5c'),
    0xf1e04: ('bl', '#0xf0de8'),
    0xf1e08: ('cmp', 'r0, #1'),
    0xf1e0c: ('bne', '#0xf1e5c'),
    0xf1e10: ('bl', '#0x355620'),
    0xf1e14: ('cmp', 'r0, #0'),
    0xf1e18: ('beq', '#0xf1e5c'),
    0xf1e24: ('ldr', 'r0, [pc, #0x38c]'),
    0xf1e28: ('str', 'r0, [sp, #0x1c]'),
    0xf1e2c: ('mov', 'r0, #0x4100'),
    0xf1e30: ('bl', '#0xf3ee4'),
    0xf1e34: ('bl', '#0x109e5c'),
    0xf1e38: ('mov', 'r0, #0x42'),
    0xf1e3c: ('bl', '#0xf3e8c'),
    0xf1e40: ('bl', '#0x109e5c'),
    0xf1e44: ('mov', 'r0, #2'),
    0xf1e48: ('bl', '#0xf3e8c'),
    0xf1e4c: ('bl', '#0x109e5c'),
    0xf1e50: ('mov', 'r0, #1'),
    0xf1e54: ('bl', '#0xf3e8c'),
    0xf1e58: ('bl', '#0x109e5c'),
    0xf1e5c: ('bl', '#0xf880'),
    0xf1e60: ('cmp', 'r0, #1'),
    0xf1e64: ('bne', '#0xf1ec4'),
    0xf1e6c: ('bl', '#0xf0de8'),
    0xf1e70: ('cmp', 'r0, #1'),
    0xf1e74: ('bne', '#0xf1ec4'),
    0xf1e78: ('bl', '#0x3c7b20'),
    0xf1e7c: ('bl', '#0xf880'),
    0xf1e80: ('cmp', 'r0, #1'),
    0xf1e84: ('bne', '#0xf1ec4'),
    0xf1e90: ('ldr', 'r0, [pc, #0x320]'),
    0xf1e94: ('mov', 'ip, #0x4100'),
    0xf1e98: ('bl', '#0xf3e08'),
    0xf1e9c: ('bl', '#0x109e5c'),
    0xf1ea0: ('mov', 'r0, #0x42'),
    0xf1ea4: ('bl', '#0xfeee8'),
    0xf1ea8: ('bl', '#0x109e5c'),
    0xf1eac: ('mov', 'r0, #2'),
    0xf1eb0: ('bl', '#0xfeee8'),
    0xf1eb4: ('bl', '#0x109e5c'),
    0xf1eb8: ('mov', 'r0, #1'),
    0xf1ebc: ('bl', '#0xfeee8'),
    0xf1ec0: ('bl', '#0x109e5c'),
    0xf3ee4: ('strh', 'r0, [sp, #0x20]'),
    0xf3ee8: ('add', 'r0, sp, #0x1c'),
    0xf3e08: ('str', 'r0, [sp]'),
    0xf3e0c: ('mov', 'r0, ip'),
    0xf3e10: ('strh', 'r0, [sp, #4]'),
    0xf3e14: ('mov', 'r0, sp'),
    0xf3e8c: ('strb', 'r0, [sp, #0x21]'),
    0xf3e90: ('add', 'r0, sp, #0x1c'),
    0xfeee8: ('strb', 'r0, [sp, #5]'),
    0xfeeec: ('mov', 'r0, sp'),
}


def main():
    output=Path(sys.argv[1])
    if output.exists():raise SystemExit('refusing to replace evidence')
    image=Image()
    anchors=[]
    for address, expected in ANCHORS.items():
        row=image.disasm(address,address+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        anchors.append(row)
    for address in (0xf1e24,0xf1e90):
        assert image.disasm(address,address+4)[0]['literal']['u32']=='0x000a0002'
    records=[]
    for base,calls in ((0xf1e34,(0xf1e34,0xf1e40,0xf1e4c,0xf1e58)),
                       (0xf1e9c,(0xf1e9c,0xf1ea8,0xf1eb4,0xf1ec0))):
        for call,last in zip(calls,(0x41,0x42,2,1)):
            packet=bytes((2,0,0x0a,0,0,last))
            index=((packet[2]<<4)|packet[3])&0xff
            argument=(packet[4]<<8)|packet[5]
            assert index==0xa0 and argument!=0x8054
            records.append({'sequence_start':f'0x{base:08x}','call':f'0x{call:08x}',
                            'local_source_first_six_bytes':packet.hex(),
                            'dispatcher_index':f'0x{index:02x}',
                            'callback_argument_if_forwarded':f'0x{argument:04x}'})
    result={'scope':'Two four-message local sequences; caller-side stack writes and helper bodies. Earlier wrapper calls, transitive alias effects, runtime guards/delivery excluded.',
            'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
            'tool_sha256':sha(Path(__file__).read_bytes()),
            'anchors':anchors,
            'windows':{'first':image.disasm(0xf1de4,0xf1e5c),
                       'second':image.disasm(0xf1e5c,0xf1ec4)},
            'records':records}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(records)} local index-a0 messages; no local 0x8054')


if __name__=='__main__':main()
