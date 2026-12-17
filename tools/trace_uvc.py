#!/usr/bin/env python3
"""Read-only UVC evidence from bounded sequential-model sections, not runtime."""
from pathlib import Path
import hashlib,json,struct
import capstone

ROOT=Path(__file__).resolve().parents[2]
DERIVED=ROOT/'open-firmware/derived/factory-sequential'
OUT=ROOT/'open-firmware/evidence/uvc'
SECTIONS={name:(DERIVED/f'{name}.decompressed').read_bytes() for name in ('text','rodata','data')}
BASES={'text':0x2000,'rodata':0x43f800,'data':0xc09b0000}
MD=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM);MD.detail=True

def read(vma,length):
 for name,base in BASES.items():
  if base<=vma and vma+length<=base+len(SECTIONS[name]):return SECTIONS[name][vma-base:vma-base+length]
 return None

def disasm(start,end):
 raw=read(start,end-start)
 if raw is None:raise ValueError('unmapped range')
 rows=[]
 for offset in range(0,len(raw)-3,4):
  instructions=list(MD.disasm(raw[offset:offset+4],start+offset))
  if not instructions:
   rows.append({'vma':hex(start+offset),'bytes':raw[offset:offset+4].hex(),'mnemonic':'undecoded','operands':''});continue
  ins=instructions[0];row={'vma':hex(ins.address),'bytes':ins.bytes.hex(),'mnemonic':ins.mnemonic,'operands':ins.op_str}
  for op in ins.operands:
   if op.type==capstone.arm.ARM_OP_MEM and op.mem.base==capstone.arm.ARM_REG_PC:
    addr=ins.address+8+op.mem.disp;literal=read(addr,4)
    if literal is not None:row['pc_literal']={'address':hex(addr),'value':hex(struct.unpack('<I',literal)[0])}
  rows.append(row)
 return rows

def direct_refs(target):
 rows=[]
 raw=SECTIONS['text']
 for offset in range(0,len(raw)-3,4):
  word=struct.unpack_from('<I',raw,offset)[0]
  if word&0x0e000000 != 0x0a000000:continue
  imm=word&0xffffff
  if imm&0x800000:imm-=0x1000000
  vma=BASES['text']+offset
  if vma+8+imm*4==target:
   rows.append({'vma':hex(vma),'instruction':disasm(vma,vma+4)[0],
                'context':disasm(max(BASES['text'],vma-16),vma+8)})
 return rows

def literal_loads(value):
 rows=[]
 raw=SECTIONS['text']
 for offset in range(0,len(raw)-3,4):
  word=struct.unpack_from('<I',raw,offset)[0]
  # ARM immediate PC-relative word LDR, any condition/destination.
  if word&0x0f7f0000!=0x051f0000:continue
  addr=BASES['text']+offset+8+((word&4095) if word&0x00800000 else -(word&4095))
  literal=read(addr,4)
  if literal and struct.unpack('<I',literal)[0]==value:
   rows.append({'vma':hex(BASES['text']+offset),'context':disasm(max(BASES['text'],BASES['text']+offset-8),BASES['text']+offset+20)})
 return rows

RANGES=[(0xb172c,0xb17d4),(0xb183c,0xb1930),(0xb1930,0xb1a28),(0xb1a28,0xb1a78),
 (0xb1c28,0xb1cd0),(0xb4cf0,0xb4d1c),(0x3fd764,0x3fd82c),(0x26c94,0x26cf8),(0x26e74,0x26e7c),
 (0x24100,0x24134),(0x150a64,0x150b10),(0xb0ae8,0xb0b20),(0xb4ddc,0xb4de8),
 (0xb07a0,0xb07b4),(0xb1650,0xb1660),(0xc1938,0xc1a0c),(0x18b70,0x18b80),
 (0x2fdf70,0x2fdf80),(0xf10c,0xf114),(0x2fdf80,0x2fe0c0),(0x2fe100,0x2fe1c0),
 (0x2fee38,0x2feee0),(0x2ff14c,0x2ff170),(0xf9618,0xf9630),
 (0x30b17c,0x30b2c4),(0x30b848,0x30b9c8),(0x30bc14,0x30bd94),(0x30bdf8,0x30be54),
 (0x30be54,0x30bed4),(0x30c4c0,0x30c580),(0x30c580,0x30ca60),
 (0x30fea0-0x10,0x30fea8),(0x3eaf24,0x3eaf6c),(0x42c728,0x42c798),(0x2ec158,0x2ec1c8),
 (0x3051a4,0x305240),(0x3056d8,0x3056fc)]

def pointer_candidates(target):
 pattern=struct.pack('<I',target)
 return {name:[hex(BASES[name]+i) for i in range(0,len(raw)-3,4) if raw[i:i+4]==pattern]
         for name,raw in SECTIONS.items()}

def descriptors():
 layout=[('configuration',0x85d8c0,9),('iad',0x85d8d8,8),('vc_interface',0x85d8e0,9),
 ('vc_header',0x85d8ec,13),('camera_terminal',0x85d8f9,17),('output_terminal',0x85d90a,9),
 ('interrupt_endpoint',0x85d914,7),('cs_interrupt_endpoint',0x85d91c,5),
 ('vs_interface',0x85d924,9),('vs_header',0x85d930,14),('mjpeg_format',0x85d940,11),
 ('mjpeg_frame',0x85d94c,38),('bulk_endpoint',0x85d974,7)]
 rows=[{'name':n,'vma':hex(a),'length':z,'bytes':read(a,z).hex(),
        'length_field_matches':read(a,1)[0]==z} for n,a,z in layout]
 dev=read(0x85d8ac,18);frame=read(0x85d94c,38);vc=read(0x85d8ec,13)
 cfg=b''.join(read(a,z) for _,a,z in layout)
 OUT.mkdir(parents=True,exist_ok=True)
 (OUT/'uvc_config_templates.bin').write_bytes(cfg)
 return {'note':'Concatenation of static templates in the order copied by 0x30bc14; not a wire capture. Runtime builder updates lengths and endpoint packet size.',
 'templates':rows,'assembled_template_size':len(cfg),'config_wTotalLength':struct.unpack_from('<H',cfg,2)[0],
 'device':{'bytes':dev.hex(),'bcdUSB':hex(struct.unpack_from('<H',dev,2)[0]),
 'class':dev[4],'subclass':dev[5],'protocol':dev[6],'ep0_max_packet':dev[7],
 'vendor_id':hex(struct.unpack_from('<H',dev,8)[0]),'product_id':hex(struct.unpack_from('<H',dev,10)[0]),
 'bcdDevice':hex(struct.unpack_from('<H',dev,12)[0])},
 'vc':{'bcdUVC':hex(struct.unpack_from('<H',vc,3)[0]),'clock_frequency_hz':struct.unpack_from('<I',vc,7)[0]},
 'frame':{'width':struct.unpack_from('<H',frame,5)[0],'height':struct.unpack_from('<H',frame,7)[0],
 'min_bitrate':struct.unpack_from('<I',frame,9)[0],'max_bitrate':struct.unpack_from('<I',frame,13)[0],
 'max_video_frame_buffer_size':struct.unpack_from('<I',frame,17)[0],
 'default_frame_interval_100ns':struct.unpack_from('<I',frame,21)[0],
 'interval_type':frame[25],'interval_values':list(struct.unpack_from('<3I',frame,26))},
 'endpoints':{'interrupt':{'address':hex(read(0x85d914,7)[2]),'attributes':read(0x85d914,7)[3],
 'template_max_packet':struct.unpack_from('<H',read(0x85d914,7),4)[0]},
 'stream':{'address':hex(read(0x85d974,7)[2]),'attributes':read(0x85d974,7)[3],
 'template_max_packet':struct.unpack_from('<H',read(0x85d974,7),4)[0],
 'builder_observed_packet_options':[64,512]}}}

def main():
 report={'note':'Bounded offline scan of ARM-aligned candidates only; data can resemble code. Raw disassembly windows include constant pools/jump tables, not all words are executable. No firmware execution; software-model output is not hardware ground truth.',
 'capstone_version':capstone.__version__,
 'artifacts':{n:{'base':hex(BASES[n]),'length':len(b),'sha256':hashlib.sha256(b).hexdigest()} for n,b in SECTIONS.items()},
 'ranges':{hex(a):disasm(a,z) for a,z in RANGES},
 'direct_branch_candidates':{hex(t):direct_refs(t) for t in (0xb1930,0xb1c28,0xb4cf0,0x3fd764,0x3fd778,0x30bc14,0x30c580,0x3eaf24)},
 'literal_load_candidates':{hex(v):literal_loads(v) for v in (0xc1401178,0xc140116c,0xc14c8e00,0xc14038e4)},
 'aligned_pointer_candidates':{hex(t):pointer_candidates(t) for t in (0x3fd764,0x3fd778,0xb1930,0x30bc14)},
 'descriptors':descriptors()}
 OUT.mkdir(parents=True,exist_ok=True)
 (OUT/'trace.json').write_text(json.dumps(report,indent=2)+'\n')
 (OUT/'descriptors.json').write_text(json.dumps(report['descriptors'],indent=2)+'\n')
 lines=[]
 for start,rows in report['ranges'].items():
  lines+=['','RANGE '+start]
  for r in rows:
   lit=r.get('pc_literal');extra=(' ; ['+lit['address']+']='+lit['value']) if lit else ''
   lines.append(f"{r['vma']} {r['bytes']} {r['mnemonic']:8} {r['operands']}{extra}")
 (OUT/'disassembly.txt').write_text('\n'.join(lines)+'\n')
 print(json.dumps({'artifacts':report['artifacts'], 'reference_counts':{t:len(rows) for t,rows in report['direct_branch_candidates'].items()},'literal_load_counts':{v:len(rows) for v,rows in report['literal_load_candidates'].items()},'frame':report['descriptors']['frame']},indent=2))

if __name__=='__main__':
 main()
