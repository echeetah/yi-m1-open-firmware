#!/usr/bin/env python3
"""Bounded A32 call-site inventory for wrapper 0x109e5c; no reachability claim."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    sites = image.branch_candidates([0x109e5c])['0x00109e5c']
    assert len(sites) == 118
    entries = []
    for site in sites:
        address = int(site['vma'], 16)
        instruction = image.disasm(address, address + 4)[0]
        assert instruction['mnemonic'].startswith('bl') or instruction['mnemonic'].startswith('b')
        assert instruction['operands'] == '#0x109e5c'
        # A local window only: it cannot prove the r0 pointer, callee effects,
        # earlier stores, branch reachability, or the runtime packet bytes.
        start = max(0x2000, address - 0x60)
        entries.append({'call': instruction, 'local_window': image.disasm(start, address + 4)})
    result = {
        'scope': 'All 118 aligned direct branch-code candidates to 0x109e5c in trusted .text, with preceding 0x60-byte windows. Local windows only; no call-graph, alias, producer, or runtime-delivery conclusion.',
        'manifest_sha256': sha((image.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'entries': entries,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(entries)} direct branch candidates; local windows only')


if __name__ == '__main__':
    main()
