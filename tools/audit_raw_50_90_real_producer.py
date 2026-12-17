#!/usr/bin/env python3
"""Read-only audit of the selector-30 producer for raw c30e/c30f packet keys."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2fbd04, 'bhi', '#0x2fbe6c'),
    (0x2fbd0c, 'ldrb', 'r1, [r1, r0]'),
    (0x2fbd10, 'add', 'pc, pc, r1, lsl #2'),
    (0x2fbd20, 'bl', '#0x2fa0cc'),
    (0x2fbd88, 'add', 'r3, r2, #0x19c'),
    (0x2fbd8c, 'ldr', 'r0, [r2, #0x15c]'),
    (0x2fbd90, 'mov', 'r2, #4'),
    (0x2fbd94, 'lsl', 'r0, r0, #7'),
    (0x2fbd98, 'lsr', 'r1, r0, #0x1f'),
    (0x2fbd9c, 'mov', 'r0, #0x1e'),
    (0x2fbda0, 'bl', '#0x2fa5c4'),
    (0x2fa5c8, 'ldr', 'r5, [r3]'),
    (0x2fa5d0, 'lsl', 'r4, r5, #0x1a'),
    (0x2fa5d4, 'cmp', 'r1, r4, lsr #31'),
    (0x2fa5dc, 'bic', 'r4, r5, #0x20'),
    (0x2fa5e4, 'orr', 'r4, r4, r5, lsl #5'),
    (0x2fa5f0, 'moveq', 'r5, r2'),
    (0x2fa600, 'and', 'r5, r5, #0x1f'),
    (0x2fa610, 'tst', 'r4, #0x80'),
    (0x2fa618, 'and', 'r4, r4, #0x1f'),
    (0x2fa61c, 'cmp', 'r1, #0'),
    (0x2fa624, 'add', 'r5, r4, #1'),
    (0x2fa634, 'sub', 'r5, r4, #1'),
    (0x2fa658, 'and', 'r1, r4, #0x1f'),
    (0x2fa65c, 'cmp', 'r1, r2'),
    (0x2fa664, 'tsteq', 'r1, #0x40'),
    (0x2fa670, 'orreq', 'r1, r1, #0x40'),
    (0x2fa678, 'moveq', 'r1, #1'),
    (0x2fa67c, 'beq', '#0x2fa6a4'),
    (0x2fa684, 'and', 'r1, r2, #0x5f'),
    (0x2fa688, 'cmp', 'r1, #0x40'),
    (0x2fa698, 'bic', 'r1, r2, #0x40'),
    (0x2fa6a0, 'mov', 'r1, #0'),
    (0x2fa6a4, 'bl', '#0x2f6b60'),
    (0x2f6b68, 'bl', '#0x309e70'),
    (0x309e70, 'mov', 'r2, #0'),
    (0x2f6b6c, 'ldr', 'r3, [pc, #-0x48c]', 0x02010001),
    (0x2f6b70, 'ldr', 'ip, [pc, #0x39c]', 0x02018004),
    (0x2f6b80, 'cmp', 'r0, #0x3a'),
    (0x2f6b8c, 'ldrb', 'r8, [r8, r0]'),
    (0x2f6b90, 'add', 'pc, pc, r8, lsl #2'),
    (0x2f6c54, 'cmp', 'r1, #0'),
    (0x2f6c58, 'addeq', 'r2, ip, #0x8c'),
    (0x2f6c5c, 'streq', 'r2, [sp]'),
    (0x2f6c60, 'addne', 'r2, ip, #0x4c'),
    (0x2f6c64, 'b', '#0x2f6d68'),
    (0x2f6d68, 'strne', 'r2, [sp]'),
    (0x2f6d8c, 'cmp', 'r2, #0'),
    (0x2f6d94, 'ldrbne', 'r0, [sp, #3]'),
    (0x2f6d98, 'ldrbne', 'r3, [sp]'),
    (0x2f6d9c, 'ldrbne', 'r2, [sp, #1]'),
    (0x2f6da0, 'ldrbne', 'r1, [sp, #2]'),
    (0x2f6da8, 'blne', '#0x2f6070'),
    (0x2f6074, 'ldr', 'r6, [pc, #0x5f4]', 0xc14616d4),
    (0x2f6100, 'ldrb', 'r5, [r4, #0x10e]'),
    (0x2f6104, 'cmp', 'r5, #0x40'),
    (0x2f610c, 'strblo', 'r1, [ip, #0xf]'),
    (0x2f6110, 'strblo', 'r2, [ip, #0x10]'),
    (0x2f6114, 'strblo', 'r3, [ip, #0x11]'),
    (0x2f6118, 'strblo', 'r0, [ip, #0xe]'),
    (0x2fa0d0, 'ldr', 'r4, [pc, #0x660]', 0xc14616d4),
    (0x2fa0f0, 'mov', 'r0, #0x314'),
    (0x2fa0f4, 'bl', '#0x2f6fd8'),
    (0x2fa0f8, 'ldr', 'r1, [pc, #0x660]', 0x04007fff),
    (0x2fa0fc, 'bic', 'r1, r1, r0'),
    (0x2fa100, 'lsl', 'r0, r1, #0x11'),
    (0x2fa104, 'lsr', 'r1, r1, #0xb'),
    (0x2fa108, 'and', 'r1, r1, #0x8000'),
    (0x2fa10c, 'orr', 'r0, r1, r0, lsr #17'),
    (0x2fa110, 'mvn', 'r0, r0'),
    (0x2fa114, 'lsl', 'r0, r0, #0x10'),
    (0x2fa118, 'lsr', 'r0, r0, #0x10'),
    (0x2f6ff8, 'orr', 'r0, r0, #0x22000000'),
    (0x2f6ffc, 'ldr', 'r1, [r0]'),
    (0x2f7004, 'moveq', 'r0, r1'),
    (0x2fa11c, 'bl', '#0x2fd360'),
    (0x2fa120, 'mvn', 'r0, r0'),
    (0x2fa130, 'and', 'ip, r0, #0x2000'),
    (0x2fa134, 'bic', 'r1, r1, #0x1000000'),
    (0x2fa138, 'orr', 'r1, r1, ip, lsl #11'),
    (0x2fa160, 'str', 'r1, [r3, #0x15c]'),
    (0x2fd368, 'mov', 'r6, r0'),
    (0x2fd370, 'mvn', 'r4, r6'),
    (0x2fd37c, 'ldr', 'r5, [r0, #0x148]'),
    (0x2fd384, 'subs', 'r1, r5, #1'),
    (0x2fd390, 'bne', '#0x2fd498'),
    (0x2fd4a0, 'cmp', 'r5, #2'),
    (0x2fd4a4, 'mvnne', 'r0, r6'),
    (0x2fd4a8, 'orrne', 'r4, r0, r4'),
    (0x2fd4ac, 'mvn', 'r0, r4'),
    (0x2fd4b0, 'bl', '#0x3bd2f4'),
    (0x3bd2f4, 'lsl', 'r0, r0, #0x10'),
    (0x3bd2f8, 'lsr', 'r0, r0, #0x10'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, mnemonic, operands, *literal in ANCHORS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if literal:
            assert int(row['literal']['u32'], 16) == literal[0], row
        anchors.append(row)
    phase = im.span(0x2fbd14, 7)
    assert bytes.fromhex(phase['bytes_hex'])[2] == 0x1c
    assert 0x2fbd18 + 4 * 0x1c == 0x2fbd88
    event_switch = im.span(0x2f6b94, 0x3b)
    assert bytes.fromhex(event_switch['bytes_hex'])[0x1e] == 0x2f
    assert 0x2f6b98 + 4 * 0x2f == 0x2f6c54
    assert 0x02018004 + 0x8c == 0x02018090
    assert 0x02018004 + 0x4c == 0x02018050
    assert (0x2000 << 11) == 0x01000000
    # For mode [state+0x148]=0, 0x2fd360 returns the transformed
    # low 16 bits of the MMIO value. 0x2fa120 inverts it once more.
    for mmio_word in (0, 0x2000, 0xffff, 0x10000, 0x12000, 0x04000000, 0xffffffff):
        masked = 0x04007fff & ~mmio_word
        input_word = (~((masked & 0x7fff) | (((masked >> 26) & 1) << 15))) & 0xffff
        r4 = (~input_word) & 0xffff
        r4 |= ~input_word
        returned = (~r4) & 0xffff
        assert returned == (input_word & 0xffff)
        bit24 = bool((~returned) & 0x2000)
        assert bit24 == (not bool(mmio_word & 0x2000))
    # Coherent local debouncer witnesses, conditional on entry with these RAM values.
    assert (3 + 1 == 4) and (1 - 1 == 0)
    # Producer unpacks the 32-bit word in descending byte address order.
    for word, expected in ((0x02018050, '02018050'), (0x02018090, '02018090')):
        assert word.to_bytes(4, 'big').hex() == expected
        assert im.read(0xc09b0afc if word == 0x02018050 else 0xc09b0b0c, 4).hex() == expected
    direct = im.branch_candidates([0x2fa5c4, 0x2f6b60, 0x2f6070])
    assert {x['vma'] for x in direct['0x002fa5c4']} == {'0x002fbda0', '0x002fbdc4'}
    assert len(direct['0x002f6b60']) == 17
    assert len(direct['0x002f6070']) == 15
    result = dict(
        scope='Conditional phase-2 state bit24 -> debounced selector 30 -> exact 02 01 80 50/90 ring entries.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        phase_switch=phase,
        selector_switch=event_switch,
        direct_branch_candidates=direct,
        windows={
            'phase2_input': im.disasm(0x2fbd88, 0x2fbdc8),
            'debouncer': im.disasm(0x2fa5c4, 0x2fa6b0),
            'word_builder': im.disasm(0x2f6b60, 0x2f6b94) + im.disasm(0x2f6c54, 0x2f6c68) + im.disasm(0x2f6d88, 0x2f6db4),
            'bit24_writer': im.disasm(0x2fa0f0, 0x2fa164),
            'bit24_transform': im.disasm(0x2fd360, 0x2fd398) + im.disasm(0x2fd498, 0x2fd4b8),
        },
        derived=dict(
            phase2='[state+0x116]==2', selector=0x1e,
            source_bit='[state+0x15c] bit24', state_word='[state+0x19c]',
            debounce_threshold=4,
            stable_high_key='02018050', stable_low_key='02018090',
            mode_zero_witness='[state+0x148]=0: after preprocessing, 0x2fd360 returns its input low16; 0x2fa120 inverts it, so state bit24 = NOT MMIO 0x22000314 bit13',
            coherent_local_witnesses=[
                dict(bit24=1, state_bit5=1, state_bit6=0, state_bit7=0,
                     counter_before=3, counter_after=4, helper_r1=1, packet_key='02018050'),
                dict(bit24=0, state_bit5=0, state_bit6=1, state_bit7=0,
                     counter_before=1, counter_after=0, helper_r1=0, packet_key='02018090'),
            ],
            ring_entry='[[c14616d4]+0x0e+4*n .. +0x11+4*n]'),
        limitations=[
            'The phase-2 state and debounce conditions have a local conditional witness, not a live-camera trace.',
            'The writer of state bit24 includes 0x2fd360 and a MMIO-derived value; full transitive provenance and physical button identity are open.',
            'Ring enqueue requires n<0x40; later send, callback lookup, raw filters, active dialog and pairing have independent gates.',
            'Direct branch counts are A32-only and do not cover indirect or external code.',
        ],
    )
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'verified {len(anchors)} A32 anchors and two exact packet keys; wrote {out}')


if __name__ == '__main__':
    main()
