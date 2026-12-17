#!/usr/bin/env python3
"""Read-only census of direct A32 callers to GUI queue sender 0x2547c."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


CALLS = {
    0x1d37c: (0x1d374, 0x10071),
    0x1d408: (0x1d400, 0x10070),
    0x2123c: (0x21234, 0x1000f1),
    0x21a54: (0x21a4c, 0x1000f1),
    0x21c7c: (0x21c74, 0x1000f0),
    0x21e80: (0x21e78, 0x1000f0),
    0x221a4: (0x2219c, 0x1000f1),
    0x226c4: (0x226bc, 0x1000f2),
    0x28210: (0x28208, 0x200102),
    0x282ac: (0x282a4, 0x200102),
    0x2841c: (0x28414, 0x200102),
}
R4_LITERAL_PC = 0x281c8


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    candidates = image.branch_candidates([0x2547c])['0x0002547c']
    assert [int(r['vma'], 16) for r in candidates] == list(CALLS)
    assert image.disasm(R4_LITERAL_PC, R4_LITERAL_PC+4)[0]['literal']['u32'] == '0x00200100'
    rows = []
    for call, (source, expected_value) in CALLS.items():
        branch = image.disasm(call, call+4)[0]
        assert (branch['mnemonic'], branch['operands']) == ('bl', '#0x2547c'), branch
        ins = image.disasm(source, source+4)[0]
        if call in (0x28210, 0x282ac):
            assert (ins['mnemonic'], ins['operands']) == ('add', 'r0, r4, #2'), ins
            assert expected_value == 0x200100+2
            origin = 'r4 literal at 0x281c8; assuming r4 remains callee-saved through this function'
        else:
            assert (ins['mnemonic'], ins['operands'].split(',')[0]) == ('ldr', 'r0'), ins
            assert int(ins['literal']['u32'], 16) == expected_value, ins
            origin = 'PC-relative literal immediately before call'
        rows.append({'call': branch, 'value_source': ins,
                     'message_code': f'0x{expected_value:08x}', 'origin_note': origin,
                     'local_window': image.disasm(call-0x20, call+4)})
    assert sum(r['message_code']=='0x00010071' for r in rows) == 1
    result = {
        'scope': 'All direct ARM-aligned branch encodings to 0x2547c in trusted .text, plus bounded local r0 dataflow. Indirect callers, altered runtime register state, and delivery/consumer effects excluded.',
        'manifest_sha256': sha((image.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'r4_constant': image.disasm(R4_LITERAL_PC,R4_LITERAL_PC+4)[0],
        'callers': rows,
        'code_histogram': {f'0x{code:08x}':sum(int(r['message_code'],16)==code for r in rows)
                           for code in sorted({int(r['message_code'],16) for r in rows})},
        'dynamic_caller_context': image.disasm(0x281a8,0x28214),
        'raw_10071_context': image.disasm(0x1d350,0x1d384),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(rows)} direct call-sites; one 0x10071, three 0x200102')


if __name__ == '__main__':
    main()
