#!/usr/bin/env python3
"""Bounded source/firmware comparison; no identity scoring or camera access.

Source-line anchors are analyst-selected. Raw-opcode checks and helper replay are
mechanical; semantic/source-line correspondence remains a documented inference.
Upstream sources are read in place with their original license, never vendored.
"""
from pathlib import Path
import argparse
import ctypes
import hashlib
import json
import re
import subprocess
import tempfile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from capstone.arm import ARM_OP_REG, ARM_OP_IMM, ARM_SFT_LSR, ARM_SFT_ASR, ARM_SFT_LSL

ROOT = Path(__file__).resolve().parents[1]
COMMITS = {'tkernel2': '5778f619bdb354443551888dc2e9aa191e684da8',
           'mtkernel3': '3a838a7e44bdf28f33d401f2b9202bde424047f1'}
TEXT_SHA = 'd4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65'
RODATA_SHA = '128e19ea68225c984d26e241977dabd7bbdc1ba8a48d137f1748f65ce8197fea'
# (id, finding, source2 path/lines, source3 path/lines, exact opcode anchors)
MATRIX = [
('startup_order', '15 factory module names follow T-Kernel2 order except resource_group; not an exact startup source match',
 'kernel/tkernel/src/tkstart.c', [87,128], 'kernel/tkernel/tkinit.c', [29,70],
 [(0x198970,'30ff2fe1'),(0x198978,'8bb2f9bb'),(0x198a44,'18a9f9eb'),(0x198a54,'b4a9f9eb')]),
('create_packet', 'first five words shared; factory bufptr+0x1c matches micro layout with name[8], contradicts T-Kernel2 expanded packet',
 'include/tk/syscall.h',[226,241], 'include/tk/syscall.h',[173,188],
 [(0x2eb4,'041095e5'),(0x2ec8,'0c0095e5'),(0x2ed8,'100095e5'),(0x2ef4,'200011e3'),(0x2f00,'1c609505')]),
('flat_errors', 'factory -11/-17/-33/-34 and -41/-42 match micro flat error mode, not T-Kernel2 main<<16',
 'include/tk/errno.h',[27,50], 'include/tk/errno.h',[68,97],
 [(0x2ec0,'0a00e013'),(0x2f08,'1000e0e3'),(0x2f1c,'2000e003'),(0x2f50,'2140e003'),(0x31b8,'2840e013'),(0x31bc,'2940e003')]),
('single_stack_create', 'free-list allocation, exinf/entry/priority, one system stack, mode=1 and dormant match micro flow; stack validation differs',
 'kernel/tkernel/src/task_manage.c',[76,173], 'kernel/tkernel/task_manage.c',[56,112],
 [(0x2f30,'004090e5'),(0x2f5c,'0c0084e5'),(0x2f70,'140084e5'),(0x2f80,'2000c4e5'),(0x2f88,'6c0084e5'),(0x2f90,'1c00c4e5'),(0x2f94,'be01c4e1'),(0x2f9c,'670200eb')]),
('static_tcb_pool', 'factory static 500 TCBs of 0x74, wrdvno=id matches micro static table initialization; T-Kernel2 allocates/configures table dynamically',
 'kernel/tkernel/src/task.c',[60,98], 'kernel/tkernel/task.c',[43,76],
 [(0x3914,'0c1080e8'),(0x3924,'2340c0e5'),(0x3928,'641080e5'),(0x392c,'740080e2'),(0x3930,'7d0f51e3')]),
('dormant_reset', 'state8, reset current/base priority, sysmode and two lock bits, then context; micro reset sequence closer than expanded T-Kernel2',
 'kernel/tkernel/src/task.c',[106,139], 'kernel/tkernel/task.c',[84,108],
 [(0x3940,'0810a0e3'),(0x3944,'2310c0e5'),(0x394c,'2110c0e5'),(0x3950,'2210c0e5'),(0x3960,'be11c0e1'),(0x396c,'0310c1e3'),(0x3978,'0c1081e8')]),
('start_state_machine', 'dormant8 -> setup start argument/exinf -> make_ready; nonexist -42 vs other -41',
 'kernel/tkernel/src/task_manage.c',[244,265], 'kernel/tkernel/task_manage.c',[190,211],
 [(0x31a8,'2300d5e5'),(0x31ac,'080050e3'),(0x31cc,'00a080e5'),(0x31d0,'041080e5'),(0x31d8,'f40100eb')]),
('ready_layout', '32-bit NUM_PRI=32 predicts top0/heads4/null104/bitmap108/klocktsk10c exactly',
 'kernel/tkernel/src/ready_queue.h',[43,69], 'kernel/tkernel/ready_queue.h',[40,78],
 [(0x38b4,'2010a0e3'),(0x38dc,'044180e5'),(0x38e0,'0c4180e5'),(0x38e4,'420f80e2')]),
('ready_fifo_and_lock', 'tail FIFO + klocked selects klocktsk + lower priority update; factory bit1 matches micro two-bit declaration, not T-Kernel2 nodiswai prefix',
 'kernel/tkernel/src/ready_queue.h',[100,117], 'kernel/tkernel/ready_queue.h',[109,128],
 [(0x39d4,'030084e8'),(0x39dc,'004081e5'),(0x39e4,'044080e5'),(0x39f4,'020010e3'),(0x39f8,'0c418515'),(0x3a08,'006085b5')]),
('ready_delete_lockwait', 'klockwait bypasses bitmap removal; clear only empty minimum, search relative and add priority, empty=32',
 'kernel/tkernel/src/ready_queue.h',[147,176], 'kernel/tkernel/ready_queue.h',[162,185],
 [(0x3a50,'010010e3'),(0x3a54,'0100c013'),(0x3a74,'4d0600eb'),(0x3a84,'202066e2'),(0x3a90,'5c0600eb'),(0x3a98,'060080a0'),(0x3a9c,'2000a0b3')]),
('byte_bitmap_helpers', 'negative guards, byte offset/8, UB mask, byte scan including zero-mask loop match micro bitop.c; T-Kernel2 uses word binary search',
 'lib/libsys/src/bitsearch1.c',[28,106], 'kernel/tstdlib/bitop.c',[36,116],
 [(0x53b0,'000051e3'),(0x53d0,'0100c0a1'),(0x53fc,'010080a1'),(0x544c,'8330a001'),(0x5450,'ff300302'),(0x5458,'faffff0a'),(0x546c,'07000102')]),
('timer_event_layout', 'factory event time64 @8/12, callback@16,arg@20 equals T-Kernel2 TMEB; current micro3 uses 32-bit ABSTIM and differs',
 'kernel/tkernel/src/timer.h',[71,78], 'kernel/tkernel/timer.h',[50,69],
 [(0x41ec,'081090e5'),(0x41f4,'0c2090e5'),(0x422c,'101090e5'),(0x4234,'14009015'),(0x4238,'31ff2f11')]),
('timer_expiry_dispatch', 'current_time64 increment1, head expiry compare/remove/nonnull callback(arg) loop; units/hardware source are not identified',
 'kernel/tkernel/src/timer.c',[175,215], 'kernel/tkernel/timer.c',[146,184],
 [(0x41dc,'011091e2'),(0x41e0,'0020a2e2'),(0x4200,'0c1051e0'),(0x4204,'0320c2e0'),(0x4230,'000051e3'),(0x4238,'31ff2f11'),(0x4248,'e7ffff1a')]),
('timer_timeout', 'callback/arg first; -1 creates self-links else current64 + signed timeout +1; micro adds TIMER_PERIOD but current event time32, T-Kernel2 uses adjust_time()',
 'kernel/tkernel/src/timer.c',[125,138], 'kernel/tkernel/timer.c',[97,109],
 [(0x4148,'102080e5'),(0x414c,'143080e5'),(0x4150,'010071e3'),(0x4154,'00008005'),(0x4158,'04008005'),(0x4174,'011091e2'),(0x4178,'081080e5'),(0x4180,'0c2080e5')]),
]

def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def signed(v): return v - 0x100000000 if v & 0x80000000 else v

class BoundedArmHelper:
    """Tiny local interpreter only for recorded 53b0..5490 helper instructions.
    Signed compare is exact for tested small offset/width operands (no overflow).
    No stack/memory model beyond bitmap; push ignored, pop/bx terminates.
    """
    def __init__(self, blob):
        md=Cs(CS_ARCH_ARM,CS_MODE_ARM); md.detail=True
        self.code={i.address:i for i in md.disasm(blob[0x33b0:0x3490],0x53b0)}
    def run(self, entry, data, offset, width=32, budget=1000):
        regs=[0]*16; regs[0]=0x1000; regs[1]=offset & 0xffffffff; regs[2]=width & 0xffffffff
        memory=bytearray(data); pc=entry; comparison=(0,0)
        def rid(name):
            return {'ip':12,'sp':13,'lr':14,'pc':15,'sb':9,'sl':10,'fp':11}.get(name,int(name[1:]) if name.startswith('r') else -1)
        def reg(op): return rid(ins.reg_name(op.reg))
        def value(op):
            v=regs[reg(op)] if op.type==ARM_OP_REG else op.imm
            if op.shift.type:
                n=op.shift.value
                if op.shift.type==ARM_SFT_LSR: v=(v & 0xffffffff)>>n
                elif op.shift.type==ARM_SFT_ASR: v=signed(v & 0xffffffff)>>n
                elif op.shift.type==ARM_SFT_LSL: v<<=n
                else: raise AssertionError('unsupported operand shift')
            return v & 0xffffffff
        for steps in range(budget):
            ins=self.code[pc]; pc+=4; mnemonic=ins.mnemonic; condition=None
            for suffix in ('ge','eq','ne','lt'):
                if mnemonic.endswith(suffix): mnemonic=mnemonic[:-2];condition=suffix;break
            a,b=comparison
            if condition and not {'ge':a>=b,'eq':a==b,'ne':a!=b,'lt':a<b}[condition]: continue
            operands=ins.operands
            if mnemonic=='push': continue
            if mnemonic in ('pop','bx'): return {'result':signed(regs[0]),'memory':memory.hex(),'steps':steps+1,'terminated':True}
            if mnemonic=='b': pc=operands[0].imm;continue
            if mnemonic=='cmp': comparison=(signed(value(operands[0])),signed(value(operands[1])));continue
            if mnemonic=='tst': comparison=(value(operands[0])&value(operands[1]),0);continue
            if mnemonic in ('ldrb','strb'):
                mem=operands[1].mem; address=regs[rid(ins.reg_name(mem.base))]+mem.disp-0x1000
                assert 0<=address<len(memory), 'out-of-bounds helper memory'
                if mnemonic=='ldrb': regs[reg(operands[0])]=memory[address]
                else: memory[address]=value(operands[0])&255
                continue
            dest=reg(operands[0]); x=value(operands[1]); y=value(operands[2]) if len(operands)>2 else 0
            if mnemonic=='mov': v=x
            elif mnemonic=='mvn': v=~x
            elif mnemonic=='add': v=x+y
            elif mnemonic=='rsb': v=y-x
            elif mnemonic=='and': v=x&y
            elif mnemonic=='bic': v=x&~y
            elif mnemonic=='orr': v=x|y
            elif mnemonic=='asr': v=signed(x)>>(y&255)
            elif mnemonic=='lsl': v=x<<(y&255)
            else: raise AssertionError((hex(ins.address),mnemonic))
            regs[dest]=v&0xffffffff
        return {'terminated':False,'steps':budget,'pc':pc,'memory':memory.hex()}

def positive_controls(repo, blob):
    """Compile original micro bitop.c in place using a temporary own type shim."""
    emulator=BoundedArmHelper(blob)
    records=[]
    with tempfile.TemporaryDirectory() as temporary:
        folder=Path(temporary); (folder/'tk').mkdir()
        (folder/'tk/tkernel.h').write_text('#include <stdint.h>\ntypedef int32_t W; typedef uint8_t UB;\n#define BIGENDIAN 0\n#define USE_FUNC_TSTDLIB_BITCLR\n#define USE_FUNC_TSTDLIB_BITSET\n#define USE_FUNC_TSTDLIB_BITSEARCH1\n')
        shared=folder/'bitop.so'
        subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-I',str(folder),
                        str(repo/'kernel/tstdlib/bitop.c'),'-o',str(shared)],check=True)
        lib=ctypes.CDLL(str(shared)); lib.knl_bitsearch1.argtypes=[ctypes.c_void_p,ctypes.c_int32,ctypes.c_int32]
        lib.knl_bitsearch1.restype=ctypes.c_int32
        for priority in range(32):
            raw=(ctypes.c_ubyte*4)(0,0,0,0);lib.knl_bitset(raw,priority)
            expected=(1<<priority).to_bytes(4,'little').hex()
            firmware=emulator.run(0x53dc,bytes(4),priority)
            assert bytes(raw).hex()==expected==firmware['memory']
            lib.knl_bitclr(raw,priority); cleared=emulator.run(0x53b0,bytes.fromhex(expected),priority)
            assert bytes(raw)==bytes(4) and cleared['memory']=='00000000'
            records.append({'kind':'set_clear','priority':priority,'bitmap_hex':expected})
            for start in range(priority+1):
                bitmap=(ctypes.c_ubyte*4).from_buffer_copy(bytes.fromhex(expected))
                result=lib.knl_bitsearch1(bitmap,start,32-start)
                firmware=emulator.run(0x5408,bytes(bitmap),start,32-start)
                assert firmware['terminated'] and firmware['result']==result==priority-start
                records.append({'kind':'search_single_bit','priority':priority,'start':start,'result':result})
        for start in range(32):
            empty=(ctypes.c_ubyte*4)(0,0,0,0)
            assert lib.knl_bitsearch1(empty,start,32-start)==-1
            firmware=emulator.run(0x5408,bytes(4),start,32-start)
            assert firmware['terminated'] and firmware['result']==-1
            records.append({'kind':'search_empty','start':start,'result':-1})
        for entry, function in [(0x53b0, lib.knl_bitclr), (0x53dc, lib.knl_bitset)]:
            raw=(ctypes.c_ubyte*4)(0x12,0x34,0x56,0x78); function(raw,-1)
            firmware=emulator.run(entry,bytes(raw),-1)
            assert firmware['terminated'] and firmware['memory']=='12345678' and bytes(raw).hex()=='12345678'
            records.append({'kind':'negative_offset_no_mutation','entry':entry})
        for offset,width in [(-1,32),(0,-1)]:
            raw=(ctypes.c_ubyte*4)(0,0,0,0)
            firmware=emulator.run(0x5408,bytes(raw),offset,width)
            assert lib.knl_bitsearch1(raw,offset,width)==-1 and firmware['terminated'] and firmware['result']==-1
            records.append({'kind':'negative_search_argument','offset':offset,'width':width,'result':-1})
        # Shared corner behavior, bounded static helper replay; separately kill only host child on timeout.
        corner=emulator.run(0x5408,b'\x01\0\0\0',1,7,1000)
        assert not corner['terminated'] and corner['pc'] in (0x5448,0x544c,0x5450,0x5454,0x5458)
        child='import ctypes,sys\nl=ctypes.CDLL(sys.argv[1]);b=(ctypes.c_ubyte*4)(1,0,0,0);print(l.knl_bitsearch1(b,1,7))'
        try:
            subprocess.run(['python3','-c',child,str(shared)],timeout=0.4,check=True,capture_output=True)
            raise AssertionError('expected bounded host corner timeout')
        except subprocess.TimeoutExpired: pass
        return {'safe_vectors':len(records),'records':records,'shared_corner':{
            'input_hex':'01000000','offset':1,'width':7,'firmware_replay':corner,
            'upstream_host':'child timeout at 0.4 seconds; process killed; not camera execution'},
            'limits':'helper-only interpreter; not full ARM emulator; no complete kernel binary equivalence'}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tkernel2',type=Path,default=Path('/private/tmp/yi-m1-upstream-tkernel2'))
    parser.add_argument('--mtkernel3',type=Path,default=Path('/private/tmp/yi-m1-upstream-mtkernel3'))
    parser.add_argument('--output',type=Path,default=ROOT/'evidence/tkernel-upstream')
    args=parser.parse_args(); repos={'tkernel2':args.tkernel2,'mtkernel3':args.mtkernel3}
    for name,path in repos.items():
        assert subprocess.check_output(['git','-C',str(path),'rev-parse','HEAD'],text=True).strip()==COMMITS[name]
    text_path=ROOT/'derived/factory-sequential/text.decompressed'; blob=text_path.read_bytes()
    ro_path=ROOT/'derived/factory-sequential/rodata.decompressed'; rodata=ro_path.read_bytes()
    assert sha(text_path)==TEXT_SHA and sha(ro_path)==RODATA_SHA
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM); mapping=[]; source_files={}
    for ident,finding,f2,l2,f3,l3,anchors in MATRIX:
        refs=[]
        for name,rel,span in [('tkernel2',f2,l2),('mtkernel3',f3,l3)]:
            path=repos[name]/rel; lines=path.read_text().splitlines()
            assert span[1]<=len(lines)
            assert subprocess.check_output(['git','-C',str(repos[name]),'show',f'HEAD:{rel}'])==path.read_bytes(), 'modified upstream source'
            source_files[f'{name}/{rel}']={'sha256':sha(path),'bytes':path.stat().st_size}
            refs.append({'repo':name,'file':rel,'lines':span,'source_sha256':sha(path),
                         'url':f'https://github.com/tron-forum/{"tkernel_2" if name=="tkernel2" else "mtkernel_3"}/blob/{COMMITS[name]}/{rel}#L{span[0]}'})
        observed=[]
        for address,raw in anchors:
            actual=blob[address-0x2000:address-0x2000+4].hex(); assert actual==raw,(ident,hex(address),actual,raw)
            ins=next(md.disasm(bytes.fromhex(raw),address))
            observed.append({'vma':address,'file_offset':address-0x2000,'bytes':raw,'instruction':f'{ins.mnemonic} {ins.op_str}'})
        mapping.append({'id':ident,'finding':finding,'source_references':refs,'firmware_opcodes':observed,
                        'status':'bounded semantic correspondence; raw anchors mechanically checked'})
    # Explicit inline startup data addresses, not a guessed pointer table.
    inits=[]
    calls=[(0x198994,0x198a68,0x198a6c),(0x1989a0,0x198a70,0x198a78),(0x1989ac,0x198a7c,0x198a84),
           (0x1989b8,0x198a88,0x198a94),(0x1989c4,0x198a98,0x198aa4),(0x1989d0,0x198aa8,0x198ab0),
           (0x1989dc,0x198ab4,0x198ac4),(0x1989e8,0x198ac8,0x198ad4),(0x1989f4,0x198ad8,0x198ae0),
           (0x198a00,0x198ae4,0x198af0),(0x198a0c,0x198af4,0x198b04),(0x198a18,0x198b08,0x198b18),
           (0x198a24,0x198b1c,0x198b2c),(0x198a30,0x198b30,0x198b3c),(0x198a3c,0x198b40,0x198b48)]
    for call,name,pointer in calls:
        name_offset=name-0x2000; end=blob.index(b'\0',name_offset)
        inits.append({'call_vma':call,'name_vma':name,'name_file_offset':name_offset,
                      'name_bytes':blob[name_offset:end+1].hex(),'name':blob[name_offset:end].decode('ascii'),
                      'pointer_vma':pointer,'pointer_file_offset':pointer-0x2000,
                      'pointer_bytes':blob[pointer-0x2000:pointer-0x2000+4].hex(),
                      'callback_vma':int.from_bytes(blob[pointer-0x2000:pointer-0x2000+4],'little')})
    upstream_order=re.findall(r'InitModule\((\w+)\);',(args.tkernel2/'kernel/tkernel/src/tkstart.c').read_text())
    assert [item['name'] for item in inits]==[name for name in upstream_order if name!='resource_group']
    attr_invalid=int.from_bytes(blob[0x12fc:0x1300],'little');assert attr_invalid==0xfffffcde
    descriptor=rodata[0x114:0x134];assert descriptor.hex()=='0000000001000000f05200001e00000000040000696e697474736b0000000000'
    helper_results=positive_controls(args.mtkernel3,blob)
    extra_files={'tkernel2':['kernel/tkernel/src/task.h','README.md','docs/TEF000-219-200401.pdf'],
                 'mtkernel3':['kernel/knlinc/kernel.h','kernel/tkernel/task.h','include/tk/syscall.h','kernel/tkernel/timer.h','README.md']}
    for name,paths in extra_files.items():
        for rel in paths:
            path=repos[name]/rel
            if path.is_file(): source_files[f'{name}/{rel}']={'sha256':sha(path),'bytes':path.stat().st_size}
    args.output.mkdir(parents=True,exist_ok=True)
    release_note=ROOT.parent/'research/YI-M1-firmware-3.2-int/3.2-int/Firmware v3.2-int_Release Note.txt'
    release_text=release_note.read_text()
    assert '09/05/2018' in release_text and '12/19/2017' in release_text
    manifest={'schema_version':1,'script_sha256':sha(Path(__file__)),
              'upstream_repositories':{name:{'path':str(path),'commit':COMMITS[name],
                  'origin':subprocess.check_output(['git','-C',str(path),'remote','get-url','origin'],text=True).strip(),
                  'license':'read upstream per-file notices; unchanged, not imported into MIT firmware'} for name,path in repos.items()},
              'firmware_inputs':{'text':{'path':str(text_path.relative_to(ROOT)),'bytes':len(blob),'sha256':TEXT_SHA},
                                 'rodata':{'path':str(ro_path.relative_to(ROOT)),'bytes':len(rodata),'sha256':RODATA_SHA}},
              'release_note':{'path':str(release_note.relative_to(ROOT.parent)), 'sha256':sha(release_note), 'lines':[6,14], 'release_date':'2018-09-05'},
              'decoder_model':'sequential-zero-ring-v1; hardware equivalence unverified',
              'source_files':source_files,'matrix_rows':len(mapping),'safe_helper_vectors':helper_results['safe_vectors'],
              'conclusion':'T-Kernel family, especially micro branch, strongly supported; exact version and vendor port not identified'}
    data={'mapping':mapping,'startup_initializers':inits,'upstream2_init_order':upstream_order,
          'attr_invalid_mask':{'literal_vma':0x32fc,'file_offset':0x12fc,'bytes':'defcffff','value':attr_invalid,'valid_complement':(~attr_invalid)&0xffffffff},
          'initial_descriptor':{'vma':0x43f914,'file_offset':0x114,'bytes':descriptor.hex()},
          'ready_layout_32bit':{'num_pri':32,'int_bytes':4,'queue_bytes':8,'top_priority':0,'queues':4,
              'null':4+32*8,'bitmap':4+32*8+4,'klocktsk':4+32*8+8}}
    for filename,value in [('manifest.json',manifest),('mapping.json',data),('helper_positive_controls.json',helper_results)]:
        (args.output/filename).write_text(json.dumps(value,indent=2)+'\n')
    print(f'PASS: {len(mapping)} bounded fingerprints, {helper_results["safe_vectors"]} source/raw-helper controls; version/port unknown')

if __name__=='__main__': main()
