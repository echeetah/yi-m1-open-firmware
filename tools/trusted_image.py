"""Address-bound read-only access to the directive's canonical software image."""
import hashlib
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[2]
OPEN = ROOT/'open-firmware'
BASES = dict(text=0x2000, rodata=0x43f800, data=0xc09b0000)


def sha(b): return hashlib.sha256(b).hexdigest()


class Image:
    def __init__(self):
        self.directory = OPEN/'derived/trusted'
        self.manifest = json.loads((self.directory/'MANIFEST.json').read_text())
        self.blobs = {}
        for s in self.manifest['sections']:
            n = s['name'][1:]
            b = (self.directory/(n+'.decompressed')).read_bytes()
            assert len(b) == s['output_length'] and sha(b) == s['output_sha256']
            self.blobs[n] = b

    def location(self, a, n=1):
        for name, base in BASES.items():
            if base <= a and a+n <= base+len(self.blobs[name]):
                return name, a-base
        raise ValueError('unmapped address '+hex(a))

    def read(self, a, n):
        name, off = self.location(a, n)
        return self.blobs[name][off:off+n]

    def u32(self, a): return struct.unpack('<I', self.read(a, 4))[0]

    def string(self, a, maximum=256):
        name, off = self.location(a)
        b = self.blobs[name][off:off+maximum]
        if b'\0' not in b: raise ValueError('unterminated bounded string')
        return b.split(b'\0')[0].decode('ascii')

    def span(self, a, n):
        name, off = self.location(a, n)
        return dict(section=name, vma=f'0x{a:08x}', decoded_file_offset=f'0x{off:08x}',
                    length=n, bytes_hex=self.read(a, n).hex())

    def disasm(self, a, end):
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        md.detail = True
        rows = []
        for pos in range(a, end-3, 4):
            row = self.span(pos, 4)
            ins = next(md.disasm(self.read(pos, 4), pos), None)
            row.update(mnemonic=ins.mnemonic if ins else 'undecoded',
                       operands=ins.op_str if ins else '')
            if ins:
                for op in ins.operands:
                    if op.type == capstone.arm.ARM_OP_MEM and op.mem.base == capstone.arm.ARM_REG_PC and not op.mem.index:
                        addr = pos+8+op.mem.disp
                        try:
                            row['literal'] = self.span(addr, 4)
                            value = self.u32(addr)
                            row['literal']['u32'] = f'0x{value:08x}'
                            try: row['literal']['pointed_string'] = self.string(value)
                            except (ValueError, UnicodeError): pass
                        except ValueError: pass
            rows.append(row)
        return rows

    def branch_candidates(self, targets):
        """ARM-aligned branch encodings; not an exhaustive reachable call graph."""
        result = {t: [] for t in targets}
        for off, (word,) in enumerate(struct.iter_unpack('<I', self.blobs['text'][:len(self.blobs['text'])//4*4])):
            if word & 0x0e000000 != 0x0a000000: continue
            imm = word & 0xffffff
            if imm & 0x800000: imm -= 0x1000000
            a = BASES['text']+off*4
            target = (a+8+imm*4) & 0xffffffff
            if target in result: result[target].append(self.span(a, 4))
        return {f'0x{t:08x}': rows for t, rows in result.items()}
