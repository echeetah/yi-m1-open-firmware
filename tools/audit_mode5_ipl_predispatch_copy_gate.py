#!/usr/bin/env python3
"""Check whether the direct 8b32 predispatch call can enter IPL copy 8ada."""

import json
from pathlib import Path
import sys

import capstone
from capstone.arm import ARM_REG_R5

from audit_mode5_ipl_plus4_callback import IPL, EXPECTED, check, offset, sha, window


def aligned_thumb_scan(blob):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.detail = True
    r5_writes, copy_branches = [], []
    for address in range(0x23008676, 0x23008ad8, 2):
        ins = next(md.disasm(blob[offset(address):offset(address)+4], address), None)
        if not ins:
            continue
        try:
            _, writes = ins.regs_access()
        except capstone.CsError:
            writes = []
        if ARM_REG_R5 in writes:
            r5_writes.append(dict(vma=f'0x{address:08x}', mnemonic=ins.mnemonic,
                                  operands=ins.op_str, bytes_hex=ins.bytes.hex()))
        if ins.mnemonic.startswith('b') and not ins.mnemonic.startswith(('bl', 'bx')):
            if ins.op_str == '#0x23008ada':
                copy_branches.append(dict(vma=f'0x{address:08x}', mnemonic=ins.mnemonic,
                                          bytes_hex=ins.bytes.hex()))
    return r5_writes, copy_branches


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    blob = IPL.read_bytes()
    assert len(blob) == 131072 and sha(blob) == EXPECTED
    thumb = capstone.CS_MODE_THUMB
    groups = {
        'read_setter': window(blob, 0x23008de4, 0x23008e04, thumb),
        'command_predispatch': window(blob, 0x23008b32, 0x23008b66, thumb),
        'preserve_command_word': window(blob, 0x2300a338, 0x2300a378, thumb),
        'helper_entry': window(blob, 0x23008676, 0x230086b0, thumb),
        'sentinel_route': window(blob, 0x230086da, 0x2300875c, thumb),
        'copy_gate': window(blob, 0x23008ac8, 0x23008ada, thumb),
    }
    setter = groups['read_setter']
    pre = groups['command_predispatch']
    keep = groups['preserve_command_word']
    entry = groups['helper_entry']
    route = groups['sentinel_route']
    gate = groups['copy_gate']
    check(setter, 0x23008df0, 'movs', 'r3, #0x20')
    check(setter, 0x23008df2, 'strb', 'r3, [r4, #0xc]')
    check(setter, 0x23008e00, 'bl', '#0x23008b32')
    assert check(pre, 0x23008b36, 'ldr', 'r4, [pc, #0x168]')['literal']['value'] == '0x2300ee50'
    check(pre, 0x23008b4a, 'ldr', 'r2, [pc, #0x15c]')
    check(pre, 0x23008b54, 'beq', '#0x23008b64')
    check(pre, 0x23008b56, 'ldr', 'r6, [r4]')
    check(pre, 0x23008b5a, 'mvns', 'r0, r0')
    check(pre, 0x23008b5c, 'str', 'r0, [r4]')
    check(pre, 0x23008b5e, 'bl', '#0x23008676')
    check(pre, 0x23008b62, 'str', 'r6, [r4]')
    check(entry, 0x23008682, 'bl', '#0x2300a338')
    assert check(keep, 0x2300a346, 'ldr', 'r0, [pc, #0x98]')['literal']['value'] == '0x2300ee50'
    check(keep, 0x2300a34a, 'str', 'r2, [sp]')
    check(keep, 0x2300a35a, 'bl', '#0x23009d1a')
    check(keep, 0x2300a364, 'str', 'r2, [r1]')
    check(route, 0x230086dc, 'ldr', 'r0, [r2]')
    check(route, 0x230086e4, 'bne', '#0x23008704')
    check(route, 0x230086f6, 'b', '#0x23008b2e')
    check(route, 0x230086f8, 'movs', 'r5, #1')
    check(route, 0x230086fa, 'mvns', 'r5, r5')
    check(route, 0x23008702, 'b', '#0x23008740')
    check(route, 0x23008744, 'cmp', 'r5, r0')
    check(route, 0x23008746, 'beq', '#0x2300875a')
    check(route, 0x23008758, 'b', '#0x23008ada')
    check(gate, 0x23008ac8, 'movs', 'r0, #1')
    check(gate, 0x23008aca, 'mvns', 'r0, r0')
    check(gate, 0x23008acc, 'cmp', 'r5, r0')
    check(gate, 0x23008ace, 'beq', '#0x23008ad8')
    check(gate, 0x23008ad6, 'bne', '#0x23008ada')
    check(gate, 0x23008ad8, 'b', '#0x23008b2e')
    writes, branches = aligned_thumb_scan(blob)
    assert [x['vma'] for x in writes] == [
        '0x230086f8', '0x230086fa', '0x23008706', '0x23008708']
    assert [x['vma'] for x in branches] == ['0x23008758', '0x23008ad6']
    prior = out.parent/'mode5-ipl-read-source-260-v2.json'
    result = {
        'scope': 'local exclusion of 8ada through 8b5e predispatch on a stable sentinel state; no global IPL readback exclusion',
        'ipl_sha256': sha(blob),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'prior_evidence_sha256': sha(prior.read_bytes()),
        'windows': groups,
        'aligned_r5_writes_in_8676_to_8ad8': writes,
        'aligned_direct_branches_to_8ada': branches,
        'conditional_derivation': [
            '8b32 sets [0x2300ee50] to -1 before its direct call to 8676 and restores the old word afterward.',
            'a338 either returns immediately or snapshots and restores that word around 9d1a, assuming non-aliased ordinary stack.',
            '8676 either exits before the copy or sees -1, sets r5=-2 on its continuing sentinel branch, and avoids 8704 normal-index branch.',
            '8758 is skipped because 8744 compares r5=-2; if control reaches 8ac8, 8ace branches to 8ad8 because r5=-2.',
            'No local instruction after 8708 writes r5 in the aligned Thumb scan; normal callees must preserve r5.',
        ],
        'limits': [
            'The result assumes normal stack isolation, callee-saved r5, stable command word despite asynchronous activity, and no computed jump into 8ada.',
            'The early 8676 flag conditions and controller behavior are runtime state; they may cause earlier exits.',
            'Other callers of 8676 and indirect effects of the command-0x20 dispatch through 7b28 are not classified.',
            'No global absence of writes to 0x5ffe0000, power-cycle persistence, or backend5 behavior is proved.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
