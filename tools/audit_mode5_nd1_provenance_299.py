#!/usr/bin/env python3
"""Bounded, read-only provenance check of the saved factory ND1 body."""

import hashlib
import json
from pathlib import Path
import struct
import sys


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / 'open-firmware/evidence/sections/factory_manifest.json'
DECOMPRESSED = ROOT / 'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin.1.ND1.decompressed'
JPEG_START = bytes.fromhex('ffd8ffe000104a464946')
JPEG_END = bytes.fromhex('ffd9')
EXPECTED_OFFSETS = (0x1400, 0x1e00, 0x2800, 0x3fd200, 0x3fdc00,
                    0x3fe600, 0x3ff000, 0x3ffa00, 0x400400)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def all_offsets(data, needle):
    result = []
    pos = 0
    while (pos := data.find(needle, pos)) >= 0:
        result.append(pos)
        pos += 1
    return result


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to overwrite evidence')
    manifest_bytes = MANIFEST.read_bytes()
    manifest = json.loads(manifest_bytes)
    source = Path(manifest['source']['path']).read_bytes()
    assert len(source) == manifest['source']['size']
    assert sha(source) == manifest['source']['sha256']
    entry = next(x for x in manifest['container'] if x['section_id'] == 'ND1')
    nd1 = source[entry['body_offset']:entry['end_offset']]
    assert len(nd1) == entry['declared_length'] == 4197888
    assert sha(nd1) == entry['sha256']
    assert struct.unpack_from('<III', nd1) == (0x99993031, 0x0005002a, 0x8ec)

    starts = all_offsets(nd1, JPEG_START)
    ends = all_offsets(nd1, JPEG_END)
    assert starts == list(EXPECTED_OFFSETS)
    assert ends == [p + 0x8ea for p in starts]
    images = []
    for start, end_marker in zip(starts, ends):
        jpeg = nd1[start:end_marker + 2]
        sof = jpeg.find(bytes.fromhex('ffc0'))
        assert sof >= 0 and sof + 10 <= len(jpeg)
        height, width = struct.unpack_from('>HH', jpeg, sof + 5)
        assert (len(jpeg), width, height) == (0x8ec, 640, 400)
        images.append({'raw_offset': hex(start), 'length': len(jpeg),
                       'width': width, 'height': height, 'sha256': sha(jpeg)})
    assert len({x['sha256'] for x in images}) == 1

    stub = DECOMPRESSED.read_bytes()
    assert len(stub) == 27
    result = {
        'scope': 'factory ND1 and a misleadingly named local derivative; no decoding or device execution',
        'source_sha256': sha(source), 'manifest_sha256': sha(manifest_bytes),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'nd1': {'file_offset': hex(entry['body_offset']), 'length': len(nd1),
                'sha256': sha(nd1), 'first_three_le_words':
                [hex(x) for x in struct.unpack_from('<III', nd1)],
                'jpeg_images': images, 'unique_jpeg_sha256_count': 1},
        'purported_decompressed': {'path': str(DECOMPRESSED), 'length': len(stub),
                                  'sha256': sha(stub), 'hex': stub.hex()},
        'limits': [
            'The 27-byte derivative cannot be used as a decoded 4-MiB ND1 body; its producing tool and intended semantics are unknown.',
            'Nine identical JPEG streams do not prove the remainder is entirely resources or exclude packed code.',
            'The first three words and container target offset have no independently established boot-stage semantics.',
            'This audit cannot identify the writer of 0x5ffe01cc or prove a NAND-to-shadow boot read.',
        ],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
