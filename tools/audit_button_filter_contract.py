#!/usr/bin/env python3
"""Bounded read-only anchor audit plus host algebraic witnesses for button filters.

The host formulas below are not target-firmware execution or hardware validation.
"""
import hashlib
import json
import sys
from pathlib import Path

from trusted_image import Image


WINDOWS = {
    (0x4006fc, 0x400750): '19cd51addc5b05c6e4c060517e5d3f3cf2d3388c8d7913654c5c4c8058245d88',
    (0x311710, 0x311720): 'df8ae9f79225b57f9b41cf01ee0745ae8e507265d36b1ecbf35410c30ed8e06a',
    (0x2f791c, 0x2f792c): 'f5676510fda558c0393a4a2cb57f42dc1a54d79da4e91b04ef1f8bc9e6e93b68',
    (0x2fa6b4, 0x2fa7c8): 'c6c543a4323c6fa5818d48b8d969c91dc97f54ebb626209fbe9219d3fca8b7a7',
    (0x2fa7c8, 0x2fa8d0): '520428bbe2665177dad7c8ef0c077a48c6485abb7944f6661ac20e5e64b4c44a',
    (0x2fa8d0, 0x2fa944): 'b2039762a2ff071c80530e104e32cc8d9de9df26096d7c90147c93e105d9ea76',
    (0x2fa944, 0x2faa90): '8089597f9fbf7ed1471dd520c5189aec5b832e630049b0b30f9d795afd0fb720',
    (0x2fa50c, 0x2fa5bc): '8064d26476a2cec40539257dc7950a499cdcec0be9865b1f584c99ad71c0a25a',
    (0x2fc138, 0x2fc188): 'e08d9defc25cc3eafd5d2b5189f8204bc61056ebae925fca77fc344e799a2136',
}

ANCHORS = {
    0x4006fc: ('ldr', 'r2, [pc, #0x4c]', 0xc15abd90),
    0x400708: ('beq', '#0x400748', None),
    0x400714: ('cmp', 'r0, #9', None),
    0x40071c: ('ldr', 'r2, [pc, #0x60]', 0x301502c0),
    0x400720: ('asr', 'r1, r0, #1', None),
    0x400724: ('ldr', 'r1, [r2, r1, lsl #2]', None),
    0x400728: ('lsl', 'r0, r0, #0x1f', None),
    0x40072c: ('lsr', 'r0, r0, #0x1b', None),
    0x400730: ('asr', 'r1, r1, r0', None),
    0x400738: ('lsr', 'r0, r0, #0x10', None),
    0x400740: ('cmp', 'r0, #0xf', None),
    0x400748: ('mvn', 'r0, #0', None),
    0x311714: ('bl', '#0x4006fc', None),
    0x311718: ('lsl', 'r0, r0, #0xe', None),
    0x31171c: ('b', '#0x2f7924', None),
    0x2f7924: ('lsr', 'r0, r0, #0x10', None),
    0x2fa6b4: ('ldr', 'r2, [pc, #0x7c]', 0xc14616d4),
    0x2fa6bc: ('cmp', 'r1, #9', None),
    0x2fa6cc: ('ldrb', 'r0, [r0, r1]', None),
    0x2fa7b4: ('ldr', 'r0, [r2]', None),
    0x2fa7b8: ('ldr', 'r0, [r0, #0x39c]', None),
    0x2fa7bc: ('lsl', 'r0, r0, #0x16', None),
    0x2fa7c0: ('lsr', 'r0, r0, #0x1f', None),
    0x2fa814: ('strh', 'r0, [r2]', None),
    0x2fa838: ('strh', 'r0, [r2]', None),
    0x2fa8a4: ('strh', 'r0, [r2]', None),
    0x2fa8c8: ('strh', 'r0, [r1]', None),
    0x2fa8d4: ('tst', 'r3, #0x400', None),
    0x2fa8d8: ('bxne', 'lr', None),
    0x2fa8dc: ('and', 'r3, r3, #0xff', None),
    0x2fa8ec: ('addlo', 'r3, r3, #1', None),
    0x2fa8fc: ('subne', 'r3, r3, #1', None),
    0x2fa900: ('strbne', 'r3, [r2, #4]', None),
    0x2fa908: ('cmp', 'r3, r1', None),
    0x2fa914: ('tsteq', 'r1, #0x200', None),
    0x2fa918: ('ldrne', 'r3, [pc, #0xdd8]', 0x2ff),
    0x2fa928: ('cmpne', 'r1, #0x200', None),
    0x2fa938: ('orreq', 'r1, r1, r0, lsr #22', None),
    0x2fa93c: ('streq', 'r1, [r2, #4]', None),
    0x2fa984: ('lsl', 'r0, r0, #0x16', None),
    0x2fa988: ('cmp', 'r1, r0, lsr #24', None),
    0x2fa9b0: ('cmp', 'r1, r0, lsr #31', None),
    0x2faa10: ('cmp', 'r1, r0, lsr #24', None),
    0x2faa38: ('cmp', 'r1, r0, lsr #31', None),
    0x2faa6c: ('lsr', 'r0, r0, #0x18', None),
    0x2faa84: ('lsr', 'r0, r0, #0x18', None),
    0x2fa51c: ('mov', 'r2, #0', None),
    0x2fa524: ('ldrh', 'r3, [r3, #4]', None),
    0x2fa528: ('cmp', 'r3, r0', None),
    0x2fa52c: ('addhi', 'r2, r2, #1', None),
    0x2fa530: ('rsbshi', 'r3, r2, #5', None),
    0x2fa534: ('bhi', '#0x2fa520', None),
    0x2fa538: ('ldrb', 'r3, [r1, #0xf]', None),
    0x2fa544: ('strbne', 'r2, [r1, #0xf]', None),
    0x2fa54c: ('strbne', 'r0, [r1, #0xe]', None),
    0x2fa558: ('ldrb', 'r2, [r1, #0x11]', None),
    0x2fa560: ('pophs', '{r0, pc}', None),
    0x2fa568: ('strb', 'r0, [r1, #0xe]', None),
    0x2fa578: ('ldrb', 'r0, [r1, #0x10]', None),
    0x2fa580: ('strbne', 'r3, [r1, #0x10]', None),
    0x2fa584: ('ldrne', 'r3, [r1]', None),
    0x2fa5a4: ('bl', '#0x2f6070', None),
    0x2fc148: ('str', 'r0, [r1, #0x290]', None),
    0x2fc158: ('str', 'r0, [r1, #0x294]', None),
    0x2fc15c: ('str', 'r0, [r1, #0x298]', None),
    0x2fc160: ('strh', 'r0, [r3, #8]', None),
    0x2fc16c: ('strb', 'r3, [r1, #0x2a1]', None),
    0x2fc170: ('str', 'ip, [r1, #0x2a4]!', None),
    0x2fc178: ('stmib', 'r1, {r0, ip}', None),
    0x2fc17c: ('strh', 'r0, [r2, #8]', None),
    0x2fc180: ('strb', 'r0, [r1, #0x10]', None),
    0x2fc184: ('strb', 'r3, [r1, #0x11]', None),
}


def quantized(raw):
    packed = ((raw << 14) & 0xffffffff) >> 16
    sample = ((packed << 22) & 0xffffffff) >> 24
    return packed, sample


def edge_step(word, sample, threshold0, threshold1):
    old = (word >> 9) & 1
    word = (word & ~0x100) | (old << 8)
    if word & 0x400:
        return word, False
    threshold = threshold1 if old else threshold0
    desired = int(threshold >= sample)
    count = word & 0xff
    if desired and count < 1:
        count += 1
    elif not desired and count > 0:
        count -= 1
    word = (word & ~0xff) | count
    if count == 1:
        word |= 0x200
    elif count == 0:
        word &= ~0x200
    return word, bool(((word >> 9) ^ (word >> 8)) & 1)


def range_step(state, sample):
    s = dict(state)
    bucket = next((i for i, t in enumerate(s['thresholds']) if t <= sample), 5)
    if bucket != s['candidate']:
        s['candidate'], s['counter'] = bucket, 0
        return s, False
    if s['counter'] >= s['hold']:
        return s, False
    s['counter'] += 1
    if s['counter'] != s['hold'] or s['confirmed'] == s['candidate']:
        return s, False
    s['confirmed'] = s['candidate']
    return s, s['event_word'] != 0


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    windows = []
    for (a, b), expected in WINDOWS.items():
        actual = hashlib.sha256(im.read(a, b - a)).hexdigest()
        assert actual == expected, hex(a)
        windows.append({'start': hex(a), 'end': hex(b), 'sha256': actual})
    anchors = []
    for a, (mnemonic, operands, literal) in ANCHORS.items():
        row = im.disasm(a, a + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), hex(a)
        if literal is not None:
            assert int(row['literal']['u32'], 16) == literal, hex(a)
        anchors.append(row)
    table = im.read(0x2fa6d4, 10)
    assert table.hex() == '02060a0e12272b2f3337'
    cases = {str(n): hex(0x2fa6d8 + 4 * table[n]) for n in (3, 5, 6, 9)}
    assert cases == {'3': '0x2fa710', '5': '0x2fa774',
                     '6': '0x2fa784', '9': '0x2fa7b4'}
    conversions = {hex(raw): {'packed': hex(quantized(raw)[0]),
                              'filter_sample': hex(quantized(raw)[1])}
                   for raw in (0, 0x1234, 0xffff, 0xffffffff)}
    assert conversions['0x1234'] == {'packed': '0x48d', 'filter_sample': '0x23'}
    assert conversions['0xffffffff'] == {'packed': '0xffff', 'filter_sample': '0xff'}
    edge = []
    word = 0
    for sample in (50, 50, 150, 150):
        word, attempt = edge_step(word, sample, 100, 100)
        edge.append({'sample': sample, 'state_word': hex(word), 'emit_attempt': attempt})
    assert [x['emit_attempt'] for x in edge] == [True, False, True, False]
    stable = []
    state = {'thresholds': [100, 0, 0, 0, 0], 'candidate': 0,
             'counter': 0, 'confirmed': 0, 'hold': 1, 'event_word': 0x0201805d}
    for sample in (50, 50, 50, 150, 150):
        state, attempt = range_step(state, sample)
        stable.append({'sample': sample, 'state': dict(state), 'emit_attempt': attempt})
    assert [x['emit_attempt'] for x in stable] == [False, True, False, False, True]
    result = {
        'classification': 'static windows and host algebraic witnesses only; target unexecuted',
        'windows': windows, 'anchors': anchors,
        'gate_switch_0x2fa6d4': {'bytes': table.hex(), 'selected_cases': cases},
        'synthetic_conversion': conversions,
        'synthetic_edge_filter': edge,
        'synthetic_range_filter': stable,
        'limitations': [
            'Host formulas are derived from selected instructions, not an independent target replay.',
            'The edge witness assumes a valid low-byte state 0 or 1 and no runtime alias writes.',
            'The range witness assumes explicit threshold and state values; actual RAM is unknown.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + '\n')
    print(f'checked {len(windows)} windows, {len(anchors)} ARM anchors and two synthetic traces')


if __name__ == '__main__':
    main()
