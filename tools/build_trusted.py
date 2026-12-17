#!/usr/bin/env python3
"""Re-extract the directive's canonical SOFTWARE input; never a hardware dump."""
from datetime import datetime
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

from m1fw.__main__ import extract

ROOT = Path(__file__).resolve().parents[2]
OPEN = ROOT / 'open-firmware'
BIN = ROOT / 'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'
ZIP = ROOT / 'research/YI-M1-firmware-3.2-int.zip'
EXPECTED = {
    'text': 'd4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65',
    'rodata': '128e19ea68225c984d26e241977dabd7bbdc1ba8a48d137f1748f65ce8197fea',
    'data': '0938ef223fdf0b48b72851b9f909e8b88c46ce6445fd3edcc29afdbd289c71a4',
}


def sha(b): return hashlib.sha256(b).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--finalize-existing', action='store_true',
                        help='validate a previously extracted directory and add its missing manifest')
    args = parser.parse_args()
    dest = OPEN / 'derived/trusted'
    if dest.exists() and not args.finalize_existing:
        raise FileExistsError('canonical directory already exists; verify it, do not replace it')
    if (dest/'MANIFEST.json').exists():
        raise FileExistsError('manifest already exists')
    raw = BIN.read_bytes()
    assert sha(raw) == '360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2'
    assert sha(ZIP.read_bytes()) == '52e3b0cb6ec5dccb851ab48675ba5bc813c6799631c18a84d8546ef86a422c87'
    with zipfile.ZipFile(ZIP) as z:
        members = [n for n in z.namelist() if n.endswith('/firmware.bin')]
        assert len(members) == 1 and z.read(members[0]) == raw
    result = (json.loads((dest/'provenance.json').read_text()) if args.finalize_existing else
              extract(BIN, None, dest, ['.text', '.rodata', '.data'], False))
    for s in result['sections']:
        assert s['output_sha256'] == EXPECTED[s['name'][1:]]
        blob = (dest/(s['name'][1:]+'.decompressed')).read_bytes()
        assert sha(blob) == s['output_sha256'] and len(blob) == s['output_length']
    result.update(created_at=datetime.now().astimezone().isoformat(),
                  status='canonical_software_model_input_not_runtime_memory',
                  authority='NEXT_RESEARCH_DIRECTIVE.md priority 0',
                  zip_sha256=sha(ZIP.read_bytes()), zip_member=members[0],
                  hardware_validation=False,
                  sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in
                           [Path(__file__).resolve(), OPEN/'tools/m1fw/lzss.py',
                            OPEN/'tools/m1fw/__main__.py', OPEN/'tools/m1fw/sections.py',
                            OPEN/'tools/m1fw/container.py']})
    (dest/'MANIFEST.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'status': result['status'], 'sections': [
        {k: s[k] for k in ('name', 'output_length', 'output_sha256')} for s in result['sections']]}))


if __name__ == '__main__': main()
