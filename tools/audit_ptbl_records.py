#!/usr/bin/env python3
"""Read only factory PTBL and .secinfo bytes; no firmware-code execution."""
import hashlib
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT/'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'
OUTPUT = ROOT/'open-firmware/evidence/sections/ptbl_record_audit_2026-10-17.json'
EXPECTED_SHA = '360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2'
PTBL_BODY_FILE_OFFSET = 0xb28a00
SECINFO_FILE_OFFSET = 0x1100


def sha(data):return hashlib.sha256(data).hexdigest()


def secinfo_from_raw(block):
    """Follow the raw linked list without importing the existing section parser."""
    addr=0x1000;seen=set();records=[]
    while addr:
        assert addr not in seen and addr%4==0 and 0x1000<=addr<=0x1fe8
        seen.add(addr);local=addr-0x1000
        next_addr,name_addr,target,length,flags,related=struct.unpack_from('<6I',block,local)
        assert 0x1000<=name_addr<0x2000
        name_local=name_addr-0x1000
        end=block.index(0,name_local)
        name=block[name_local:end].decode('ascii')
        records.append(dict(name=name,record_logical_address=addr,
                            record_file_offset=SECINFO_FILE_OFFSET+local,
                            address=target,length=length,flags=flags,
                            next_record_address=next_addr,related_record_address=related))
        addr=next_addr
    assert len(records)==55
    return records


def main():
    raw=SOURCE.read_bytes();assert len(raw)==11704832 and sha(raw)==EXPECTED_SHA
    body=raw[PTBL_BODY_FILE_OFFSET:PTBL_BODY_FILE_OFFSET+4096]
    assert len(body)==4096 and body[:4]==b'@PEI'
    version,count=struct.unpack_from('<II',body,4)
    assert (version,count)==(1,13)
    assert sum(body)==5181
    records=[]
    for index in range(count):
        local=12+24*index;words=struct.unpack_from('<6I',body,local)
        ident,flags_a,flags_b,ram,start,units=words
        records.append(dict(index=index,local_offset=local,
                            file_offset=PTBL_BODY_FILE_OFFSET+local,
                            bytes_hex=body[local:local+24].hex(),
                            words=[f'0x{x:08x}' for x in words],
                            partition_id=f'0x{ident:08x}',flags_a=flags_a,flags_b=flags_b,
                            ram_address=f'0x{ram:08x}',start_unit=start,
                            unit_count=units,end_unit_exclusive=start+units))
    assert len({r['partition_id'] for r in records})==13
    assert all(records[i]['end_unit_exclusive']==records[i+1]['start_unit'] for i in range(12))
    assert all(w!='0x00002083' for r in records for w in r['words'])
    end=12+24*count
    assert end==0x144 and not any(body[end:])
    sections=secinfo_from_raw(raw[SECINFO_FILE_OFFSET:SECINFO_FILE_OFFSET+4096])
    mapped=[]
    for record in records:
        ram=int(record['ram_address'],16)
        if not ram:continue
        hits=[s for s in sections if s['address']==ram]
        assert len(hits)==1
        hit=hits[0]
        assert hit['length']%record['unit_count']==0
        ratio=hit['length']//record['unit_count']
        mapped.append(dict(index=record['index'],partition_id=record['partition_id'],
                           secinfo_name=hit['name'],secinfo_record_file_offset=hit['record_file_offset'],
                           matching_address=record['ram_address'],secinfo_length=hit['length'],
                           unit_count=record['unit_count'],implied_logical_bytes_per_unit=ratio))
    assert len(mapped)==7 and all(x['implied_logical_bytes_per_unit']==512 for x in mapped)
    result=dict(scope='static bytes only; no original firmware instructions or device executed',
                source_path=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),
                producer_sha256=sha(Path(__file__).read_bytes()),
                ptbl_body_file_offset=PTBL_BODY_FILE_OFFSET,ptbl_body_length=len(body),
                ptbl_body_sha256=sha(body),ptbl_sum_unsigned_bytes=sum(body),
                magic='@PEI',version=version,record_count=count,record_bytes=24,
                populated_table_end_local=end,zero_padding_bytes=len(body)-end,
                command_0x2083_occurrences_among_record_words=0,
                consecutive_unit_ranges=True,
                secinfo_block_file_offset=SECINFO_FILE_OFFSET,
                secinfo_record_count=len(sections),
                secinfo_block_sha256=sha(raw[SECINFO_FILE_OFFSET:SECINFO_FILE_OFFSET+4096]),
                ram_address_length_correlations=mapped,records=records,
                interpretation_limits=['0x2083 is a driver request code in separate ARM code, not a PTBL record word',
                    '512 is an internal logical-size correlation, not a measured NAND page size',
                    'matching RAM address and length support a section name but do not prove physical contents or update policy',
                    'flags_a/flags_b semantics are not established by their repeated values'])
    with OUTPUT.open('x') as file:file.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(records=count,secinfo_correlations=len(mapped),
                          contiguous=True,word_2083_count=0,ptbl_sum=sum(body))))


if __name__=='__main__':main()
