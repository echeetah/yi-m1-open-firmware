#!/usr/bin/env python3
"""Bounded offline IRQ/timer contract. No device access or firmware execution."""
from pathlib import Path
import hashlib,json,struct,sys
import capstone
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'open-firmware/tools'))
from m1fw.container import parse_container
from m1fw.sections import parse_secinfo
OUT=ROOT/'open-firmware/evidence/irq-timer'
FACTORY=ROOT/'agent-tasks/work/unpack_original/firmware.bin'
DERIVED=ROOT/'open-firmware/derived/factory-sequential'
MD=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM);MD.detail=True

def sha(raw):return hashlib.sha256(raw).hexdigest()
raw=FACTORY.read_bytes();envelopes=parse_container(raw);body=envelopes[0].body
records=parse_secinfo(body[0x1000:0x2000]);by_name={r.name:r for r in records}
regions=[]
for name in ('.vector','.itcm','.syscall'):
 record=by_name[name]
 if record.load_address is None or record.load_length!=record.length:raise ValueError('Expected direct equal-length section')
 offset=record.load_address-0x10000000
 blob=body[offset:offset+record.length]
 if len(blob)!=record.length:raise ValueError('Raw section out of bounds')
 regions.append({'name':name,'vma':record.vma,'data':blob,'record':record.to_dict(),
                 'container_file_offset':envelopes[0].body_offset+offset})
text=(DERIVED/'text.decompressed').read_bytes()
if sha(text)!='d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65':raise ValueError('Corrected text identity differs')
regions.append({'name':'.text','vma':0x2000,'data':text})
data=(DERIVED/'data.decompressed').read_bytes()
regions.append({'name':'.data','vma':0xc09b0000,'data':data})

def read(addr,count):
 for region in regions:
  offset=addr-region['vma']
  if 0<=offset and offset+count<=len(region['data']):return region['data'][offset:offset+count]
 return None

def word(addr):
 blob=read(addr,4)
 if blob is None:raise ValueError(f'Unmapped {addr:#x}')
 return struct.unpack('<I',blob)[0]

def disasm(start,end):
 raw=read(start,end-start)
 if raw is None:raise ValueError(f'Unmapped range {start:#x}..{end:#x}')
 result=[]
 for offset in range(0,len(raw)-3,4):
  decoded=list(MD.disasm(raw[offset:offset+4],start+offset))
  row={'vma':start+offset,'bytes':raw[offset:offset+4].hex()}
  if not decoded:row.update(mnemonic='raw',operands='');result.append(row);continue
  ins=decoded[0];row.update(mnemonic=ins.mnemonic,operands=ins.op_str)
  for operand in ins.operands:
   if operand.type==capstone.arm.ARM_OP_MEM and operand.mem.base==capstone.arm.ARM_REG_PC and not operand.mem.index:
    addr=ins.address+8+operand.mem.disp;blob=read(addr,4)
    if blob is not None:row['literal']={'vma':addr,'word':struct.unpack('<I',blob)[0]}
  result.append(row)
 return result

def refs(target):
 result=[]
 for offset in range(0,len(text)-3,4):
  instruction=struct.unpack_from('<I',text,offset)[0]
  if instruction&0x0e000000!=0x0a000000:continue
  rel=instruction&0xffffff
  if rel&0x800000:rel-=0x1000000
  vma=offset+0x2000
  if vma+8+rel*4==target:result.append({'vma':vma,'context':disasm(vma-20,vma+8)})
 return result

WINDOWS=[(0,0x44,'raw_vectors'),(0x80,0x16c,'raw_itcm'),(0x1800,0x180c,'raw_syscall'),
 (0x4074,0x40fc,'timer_initializer'),(0x40fc,0x41c8,'deadline_queue'),(0x41c8,0x42c0,'software_tick'),
 (0x4db8,0x4df4,'tick_callback'),(0x4ec4,0x5004,'irq_wrappers_and_return'),
 (0x5074,0x50f8,'irq_entry'),(0x51c8,0x52f0,'callback_registration'),(0x5384,0x53ac,'mask_restore'),
 (0x5490,0x55b0,'timer_interrupt_demux_and_query'),(0x55b0,0x56a8,'timer_channel_configuration'),
 (0x56a8,0x58ac,'timer_channel_stop_query_ack'),(0x58ac,0x58d8,'timer_clock_prepare'),
 (0x5aac,0x5b0c,'MMIO_pointer_binding'),(0x5b0c,0x5c50,'controller_init_priority'),
 (0x5c50,0x5eb4,'controller_bind_enable_ack_read'),(0x5eb4,0x5f34,'controller_shared_helpers'),
 (0x14b730,0x14b73c,'timer_init_guard'),(0x18e814,0x18e8dc,'division_helper')]

def main():
 OUT.mkdir(parents=True,exist_ok=True)
 for region in regions[:3]:(OUT/(region['name'][1:]+'.raw.bin')).write_bytes(region['data'])
 frequency=word(0x5808);reload_count=frequency//1000
 assert frequency==12000000 and word(0x42a0)==0x4db8 and word(0xc09b0030)==0xc15cb6e4
 timer_channel_base=word(0x5af4);timer_pending_base=timer_channel_base+0x80
 report={'scope':'Static corrected-software-model plus raw factory vector/itcm bytes. No target execution, measured clock, or chip identification.',
 'capstone_version':capstone.__version__,'factory_container_sha256':sha(raw),
 'mapped_regions':[{k:v for k,v in r.items() if k!='data'}|{'size':len(r['data']),'sha256':sha(r['data'])} for r in regions],
 'windows':{name:disasm(start,end) for start,end,name in WINDOWS},
 'bounded_direct_branch_candidates':{hex(t):refs(t) for t in (0x4074,0x55b0,0x5c50,0x5490,0x4db8,0x41c8)},
 'vector_IRQ':{'vector_vma':0x18,'literal_vma':0x38,'literal_target':word(0x38)},
 'handler_chain':[
  {'stage':'raw vector','address':0x18,'target':0x5074},
  {'stage':'read controller index','address':0x5e94,'MMIO_read':0x22800000,'mask':0x7f,'entry_skip_value':0x1f},
  {'stage':'primary callback table','base':0xc15cb6e4,'index':4,'installed_callback':0x4ecc},
  {'stage':'wrapper secondary callback table','base':0xc15cb2d8,'index':4,'installed_callback':0x5490},
  {'stage':'timer demux per-channel callback table','base':0xc14de44c,'index':0,'installed_callback':0x4db8},
  {'stage':'software tick','address':0x41c8,'counter_address':0xc15ca5b4,'increment':1}],
 'timer_configuration':{'query_callback':0x557c,'advertised_frequency_constant':frequency,
 'advertised_counter_max':0xffffff,'advertised_channel_count':8,
 'division_ABI':'r0 divisor, r1 dividend; r0 quotient, r1 remainder',
 'initializer_divisors':[1000,1000000],'channel':0,'count':reload_count,
 'descriptor_words':[reload_count,0x4db8,0x37,0],
 'control_word_for_this_descriptor':(reload_count<<8)|0x50,
 'timing_inference':'Intended nominal 1000 ticks/s if advertised frequency and hardware count semantics hold. Actual frequency and count-vs-count+1 behavior not measured.',
 'counts_per_microsecond_constant_stored_at_C1400014':frequency//1000000},
 'MMIO_sequence_selected_success_path':[
  {'at':'0x5878 IRQ controller preparation','operation':'RMW_OR','address':0x300021b0,'mask':0x10},
  {'at':'0x5878 IRQ controller preparation','operation':'RMW_OR','address':0x300021b4,'mask':0x100111},
  {'at':'0x58ac timer preparation','operation':'RMW_OR','address':0x300021b0,'mask':0x1010},
  {'at':'0x58ac timer preparation','operation':'RMW_OR','address':0x300021b8,'mask':0x10},
  {'at':'0x552c..0x5548 all timer channels','operation':'WRITE_EACH_8_CHANNELS_STRIDE_16','base':timer_channel_base,'offset':8,'value':0},
  {'at':'0x552c..0x5548 all timer channels','operation':'WRITE_EACH_8_CHANNELS_STRIDE_16','base':timer_channel_base,'offset':0,'value':0x40},
  {'at':'0x5e18 controller index 4 clear','operation':'WRITE','address':0x22800004,'value':0xffffffef,'semantics':'clear/ack inferred from complement-mask pattern'},
  {'at':'0x5cb0 controller index 4 enable','operation':'RMW_OR','address':0x22800024,'mask':0x10},
  {'at':'0x5650 timer channel0 config','operation':'WRITE','address':timer_channel_base,'value':(reload_count<<8)|0x50},
  {'at':'0x57a0 timer channel0 pending clear','operation':'WRITE','address':timer_pending_base+4,'value':0xfffffffe,'semantics':'clear/ack inferred from complement-mask pattern'},
  {'at':'0x569c timer channel0 start','operation':'WRITE','address':timer_channel_base+8,'value':1},
  {'at':'0x54d0 demux','operation':'READ_AND_SOFTWARE_MASK','address':timer_pending_base+4,'mask_address':0xc14de438},
  {'at':'0x54dc demux','operation':'WRITE_COMPLEMENT_OF_MASKED_PENDING','address':timer_pending_base+4}],
 'timeout_node_layout':{'next':0,'prev':4,'deadline_low':8,'deadline_high':12,'callback':16,'callback_argument':20},
 'timeout_lower_level_model':{'relative_insertion_VMA':0x4148,'deadline_formula':'now + signed_relative + 1 (64-bit)',
 'infinite_relative_value':-1,'expiry_condition':'deadline <= current_software_tick',
 'examples_at_now_100':[{'relative':n,'deadline':100+n+1,'ticks_until_expiry':n+1} for n in (0,1,10)],
 'qualification':'Higher-level API validation/adjustments can alter caller-visible semantics; this is the traced lower-level insertion routine.'},
 'limitations':['Numeric controller slot4 is observed; external interrupt-pin/physical-line identity is unknown.',
 'Complement write sequences are observed; W0C/ack semantics and register names are inferred without a matched chip TRM.',
 'Software-model decoding is not hardware readback; no timer IRQ or frequency observed on device.',
 'No execution of firmware instructions, no camera access, no configuration or flash writes.']}
 old=(ROOT/'agent-tasks/work/unpack_original/firmware.bin.0.00008192.decompressed').read_bytes()
 report['old_text_sha256']=sha(old)
 report['old_vs_corrected_instruction_changes']=[]
 for start,end,name in WINDOWS:
  if start<0x2000:continue
  for addr in range(start,end,4):
   prior=old[addr-0x2000:addr-0x2000+4];current=read(addr,4)
   if prior==current:continue
   old_ins=list(MD.disasm(prior,addr))
   report['old_vs_corrected_instruction_changes'].append({'window':name,'vma':addr,
      'old_bytes':prior.hex(),'old_decode':[(i.mnemonic,i.op_str) for i in old_ins],
      'corrected':disasm(addr,addr+4)[0]})
 report['controller_initialization_observed']=[
  {'at':'0x5bcc loop in 0x5b0c','operation':'SET_EACH_PACKED_BYTE','base':0x22800034,'index_count':128,'value':0x6e},
  {'at':'0x5b54','operation':'RMW_OR','address':0x22800000,'mask':0x02000000},
  {'at':'0x5d78 called with 0','operation':'RMW_CLEAR','address':0x22800000,'mask':0x40000000},
  {'at':'0x5dc4 called with 0x7f','operation':'RMW_REPLACE','address':0x22800000,'mask':0x007f0000,'replacement_bits':0x007f0000},
  {'at':'0x5b6c..0x5bbc','operation':'WRITE_ZERO_EACH','base':0x22800000,
   'offsets':[0x24,0x28,0x2c,0x30,4,8,12,16,0xb4,0xb8,0xbc,0xc0,0xc4,0xc8,0xcc,0xd0,0xd4,0xd8,0xdc,0xe0,0xe4]},
  {'at':'0x5bc4','operation':'WRITE','address':0x228001a0,'value':1}]
 report['timer_pointer_bindings_5AAC']={
  '0xC14DE43C':'0x22810080','0xC14DE440':'0x22A10400','0xC14DE444':'0x22B10600','0xC14DE448':'0x22910200',
  '0xC14DE46C':'0x22810000','0xC14DE470':'0x22A10300','0xC14DE474':'0x22B10500','0xC14DE478':'0x22910100'}
 (OUT/'contract.json').write_text(json.dumps(report,indent=2)+'\n')
 lines=[]
 for name,rows in report['windows'].items():
  lines+=['','WINDOW '+name+' (raw words may include data/literal pools)']
  for r in rows:
   lit=r.get('literal');suffix=f" ; [{lit['vma']:#x}]={lit['word']:#010x}" if lit else ''
   lines.append(f"{r['vma']:08x} {r['bytes']} {r['mnemonic']:8} {r['operands']}{suffix}")
 (OUT/'disassembly.txt').write_text('\n'.join(lines)+'\n')
 print(json.dumps({'vector_IRQ':report['vector_IRQ'],'handler_chain':report['handler_chain'],
 'timer_configuration':report['timer_configuration'],'reference_counts':{k:len(v) for k,v in report['bounded_direct_branch_candidates'].items()}},indent=2))

if __name__=='__main__':main()
