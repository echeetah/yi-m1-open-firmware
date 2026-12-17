"""Bounded ELF32 little-endian ARM load segments for local test fixtures."""
import struct

def segments(blob):
    if len(blob)<52 or blob[:7]!=b'\x7fELF\x01\x01\x01':raise ValueError('ELF32 little-endian required')
    header=struct.unpack_from('<16sHHIIIIIHHHHHH',blob)
    if header[2]!=40:raise ValueError('ARM ELF required')
    phoff,phsize,count=header[5],header[9],header[10]
    if phsize!=32 or phoff+count*phsize>len(blob):raise ValueError('invalid program headers')
    out=[]
    for index in range(count):
        kind,offset,address,physical,filesz,memsz,flags,align=struct.unpack_from('<8I',blob,phoff+index*32)
        if kind!=1:continue
        if filesz>memsz or offset+filesz>len(blob) or address+memsz>0x100000000:raise ValueError('invalid LOAD bounds')
        if flags&3==3:raise ValueError('RWX fixture segment refused')
        if memsz:out.append(dict(address=address,file_offset=offset,file_bytes=filesz,memory_bytes=memsz,flags=flags))
    if not out:raise ValueError('no LOAD segments')
    return out

def map_writable(uc,load_segments,blob=None):
    """Map only page-separated writable segments; text mapped by caller."""
    from unicorn import UC_PROT_READ,UC_PROT_WRITE
    for segment in load_segments:
        if not segment['flags']&2:continue
        begin=segment['address']&~4095;end=(segment['address']+segment['memory_bytes']+4095)&~4095
        uc.mem_map(begin,end-begin,UC_PROT_READ|UC_PROT_WRITE)
        if segment['file_bytes']:
            if blob is None:raise ValueError('initialized writable data needs ELF bytes')
            start=segment['file_offset'];uc.mem_write(segment['address'],blob[start:start+segment['file_bytes']])

def load(uc,blob):
    from unicorn import UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC
    for segment in segments(blob):
        flags=segment['flags'];protection=(UC_PROT_READ if flags&4 else 0)|(UC_PROT_WRITE if flags&2 else 0)|(UC_PROT_EXEC if flags&1 else 0)
        begin=segment['address']&~4095;end=(segment['address']+segment['memory_bytes']+4095)&~4095
        uc.mem_map(begin,end-begin,protection)
        if segment['file_bytes']:
            start=segment['file_offset'];uc.mem_write(segment['address'],blob[start:start+segment['file_bytes']])
