#!/usr/bin/env python3
"""Bounded RIFF/WAVE and zlib/Adler checks; no hardware-equivalence assertion."""
import io
import json
import struct
import wave
import zlib
from trusted_image import Image, OPEN, ROOT, BASES, sha


def occurrences(b, pattern):
    i = 0
    while (i := b.find(pattern, i)) >= 0:
        yield i
        i += 1


def riff(blob, offset):
    if blob[offset:offset+4] != b'RIFF' or blob[offset+8:offset+12] != b'WAVE':
        return None
    size = struct.unpack_from('<I', blob, offset+4)[0]
    end = offset+8+size
    if size < 36 or end > len(blob): return None
    chunks, pos, fmt, payload = [], offset+12, None, None
    while pos+8 <= end:
        typ = blob[pos:pos+4]
        count = struct.unpack_from('<I', blob, pos+4)[0]
        if count > end-pos-8: return None
        chunks.append(dict(tag=typ.decode('ascii', errors='backslashreplace'), offset=pos-offset, size=count))
        if typ == b'fmt ':
            if count < 16: return None
            fmt = struct.unpack_from('<HHIIHH', blob, pos+8)
        if typ == b'data': payload = count
        pos += 8+count+(count & 1)
    if pos != end or fmt is None or payload is None: return None
    encoding, channels, rate, byte_rate, align, bits = fmt
    if encoding != 1 or not channels or bits not in (8, 16, 24, 32): return None
    if align != channels*((bits+7)//8) or byte_rate != rate*align or payload % align: return None
    raw = blob[offset:end]
    with wave.open(io.BytesIO(raw)) as w:
        assert (w.getnchannels(), w.getframerate(), w.getsampwidth(), w.getnframes()) == (channels, rate, bits//8, payload//align)
    return dict(size=len(raw), sha256=sha(raw), channels=channels, rate=rate,
                bits=bits, frames=payload//align, chunks=chunks,
                validation='RIFF chunk bounds + PCM arithmetic + independent stdlib wave parser')


def zstream(blob, offset):
    # Reject impossible RFC1950 CMF/FLG before invoking independent libz.
    if offset+2 > len(blob): return None
    cmf, flg = blob[offset:offset+2]
    if cmf & 15 != 8 or cmf >> 4 > 7 or (cmf*256+flg) % 31 or flg & 32: return None
    d = zlib.decompressobj()
    try:
        out = d.decompress(blob[offset:offset+2*1024*1024], 2*1024*1024)
    except zlib.error: return None
    if not d.eof or len(out) < 16: return None
    size = min(2*1024*1024, len(blob)-offset)-len(d.unused_data)
    return dict(compressed_size=size, output_size=len(out), output_sha256=sha(out),
                expected_adler32=f'0x{int.from_bytes(blob[offset+size-4:offset+size], "big"):08x}',
                calculated_adler32=f'0x{zlib.adler32(out):08x}',
                compressed_sha256=sha(blob[offset:offset+size]),
                validation='independent stdlib/libz DEFLATE decoder, end-of-stream and Adler32')


def main():
    im = Image()
    out = OPEN/'evidence/directive-p0'
    result = dict(scope='two canonical sections; self-checking embedded formats, no silicon oracle',
                  formats=[], signature_inventory={}, positive_controls={}, negative_controls={})
    # A generated ordinary PCM file calibrates both the new structural parser and wave.
    b = io.BytesIO()
    with wave.open(b, 'wb') as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(8000); w.writeframes(b'\0\0'*8)
    control = b.getvalue()
    assert riff(control, 0)
    broken = bytearray(control); broken[4:8] = (0x7fffffff).to_bytes(4, 'little')
    assert riff(bytes(broken), 0) is None
    z = zlib.compress(bytes(range(256)))
    assert zstream(z, 0)
    bad = z[:-1]+bytes([z[-1] ^ 1])
    assert zstream(bad, 0) is None
    result['positive_controls'] = dict(generated_pcm=True, generated_zlib=True)
    result['negative_controls'] = dict(impossible_riff_length_rejected=True, corrupted_adler_rejected=True)
    legacy_dir = ROOT/'research/YI-M1-firmware-3.2-int/3.2-int'
    filenames = dict(rodata='firmware.bin.0.03127296.decompressed', data='firmware.bin.0.07251968.decompressed')
    for name in ('rodata', 'data'):
        blob = im.blobs[name]
        legacy = (legacy_dir/filenames[name]).read_bytes()
        result['signature_inventory'][name] = {tag: len(list(occurrences(blob, pattern))) for tag, pattern in
                                              [('RIFF', b'RIFF'), ('PNG', b'\x89PNG\r\n\x1a\n'), ('JPEG_SOI', b'\xff\xd8\xff')]}
        for off in occurrences(blob, b'RIFF'):
            r = riff(blob, off)
            if r:
                r.update(format='RIFF/WAVE', section=name, decoded_offset=f'0x{off:08x}',
                         vma=f'0x{BASES[name]+off:08x}', legacy_same_offset_valid=bool(riff(legacy, off)))
                result['formats'].append(r)
        # Byte 0x78 covers observed 32KiB-window CMF; this is a bounded search,
        # not proof that no smaller-window zlib stream exists.
        for off in occurrences(blob, b'\x78'):
            r = zstream(blob, off)
            if r:
                r.update(format='zlib', section=name, decoded_offset=f'0x{off:08x}',
                         vma=f'0x{BASES[name]+off:08x}', legacy_same_offset_valid=bool(zstream(legacy, off)))
                result['formats'].append(r)
    result['source_sha256'] = sha(__import__('pathlib').Path(__file__).read_bytes())
    with (out/'format-oracles.json').open('x') as f: json.dump(result, f, indent=2)
    print(json.dumps({'formats': [{k:v for k,v in r.items() if k not in ('chunks','sha256','compressed_sha256','output_sha256')} for r in result['formats']]}))


if __name__ == '__main__': main()
