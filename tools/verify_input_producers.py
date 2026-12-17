#!/usr/bin/env python3
"""Recheck critical input-table and GUI-stack bytes against trusted sections."""
import json
from pathlib import Path
from trusted_image import Image

EXPECTED={
    0x1e7f0:'020057e3', 0x1e9d4:'9020a013', 0x1e9dc:'74b8051b',
    0x1eef8:'082091e5', 0x1ecf4:'32ff2fe1',
    0x57260:'d0209fe5', 0x5726c:'06008de9', 0x572d0:'3c1dffeb',
    0x57e44:'28239fe5', 0x57e50:'06008de9', 0x57e9c:'491affeb',
    0x58554:'34269fe5', 0x58560:'06008de9', 0x585e4:'7718ffeb',
    0x6ee20:'90219fe5', 0x6ee2c:'06008de9', 0x6ee34:'63befeeb',
    0xb2174:'38209fe5', 0xb2180:'06008de9', 0xb2190:'8cb1fdeb',
    0x14961c:'080094e5', 0x149620:'cd0700eb', 0x14b574:'020183e7',
    0xef4ec:'000091e5',
}
im=Image(); checks=[]
for address,want in EXPECTED.items():
    row=im.disasm(address,address+4)[0]
    assert row['bytes_hex']==want,(hex(address),row['bytes_hex'],want)
    checks.append(row)
dst=Path('open-firmware/evidence/input-producers-verified.json')
if dst.exists():raise SystemExit('refuse overwrite')
dst.write_text(json.dumps({'passed':len(checks),'checks':checks,
                           'manifest':str(im.directory/'MANIFEST.json')},indent=2)+'\n')
print('verified',len(checks),'address-bound instructions')
