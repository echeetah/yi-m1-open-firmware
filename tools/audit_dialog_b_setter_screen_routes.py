#!/usr/bin/env python3
"""Read-only direct-route census for seven conditional B=1 setter call sites."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


# Each edge is (branch address, target) on one screen callback route.
ROUTES = [
    {'registry_index':2,'screen_id':0xb00,'descriptor':0xc09b89b4,
     'callback':0x13994c,'edges':[(0x1399bc,0x1396c4),(0x139770,0x136f54)],
     'pop':0x139718,'setter_sites':[0x136fbc], 'helper_sites':[0x136fb4]},
    {'registry_index':11,'screen_id':0xf00,'descriptor':0xc09b9760,
     'callback':0x13bd28,'edges':[(0x13bd60,0x13bb9c),(0x13bc3c,0x13b7e0),
                                  (0x13bc48,0x13b82c)],
     'pop':0x13bbec,'setter_sites':[0x13b824,0x13b878],
     'helper_sites':[0x13b81c,0x13b870]},
    {'registry_index':23,'screen_id':0x1800,'descriptor':0xc09c7aa4,
     'callback':0x17068c,'edges':[(0x1706b8,0x170258),(0x1702bc,0x16e82c)],
     'pop':0x1702a8,'setter_sites':[0x16e870], 'helper_sites':[0x16e868]},
    {'registry_index':24,'screen_id':0x1803,'descriptor':0xc09c7f4c,
     'callback':0x1723e0,'edges':[(0x17240c,0x171fb4),(0x172018,0x170ae0)],
     'pop':0x172004,'setter_sites':[0x170b24], 'helper_sites':[0x170b1c]},
    {'registry_index':12,'screen_id':0x1100,'descriptor':0xc09c8cf4,
     'callback':0x1750bc,'edges':[(0x175100,0x174c44),(0x174cf8,0x1733e0),
                                  (0x174d04,0x17342c)],
     'pop':0x174ca0,'setter_sites':[0x173424,0x173478],
     'helper_sites':[0x17341c,0x173470]},
]


def one(image, address):
    return image.disasm(address,address+4)[0]


def main():
    target=Path(sys.argv[1])
    if target.exists():raise SystemExit('refusing to replace evidence')
    image=Image()
    pair=image.u32(0x61bb74)
    assert (pair,image.u32(pair),image.u32(pair+0x414))==(0xc09ccc58,0x1d00,0x186118)
    rows=[]; checked=[]
    for route in ROUTES:
        index=route['registry_index']; descriptor=image.u32(0x61bb10+4*index)
        assert descriptor==route['descriptor']
        assert image.u32(descriptor)==route['screen_id']
        assert image.u32(descriptor+0x414)==route['callback']
        item={k:v for k,v in route.items() if k not in ('edges','pop','setter_sites','helper_sites')}
        item['registry_slot']=image.span(0x61bb10+4*index,4)
        item['id_word']=image.span(descriptor,4)
        item['callback_word']=image.span(descriptor+0x414,4)
        item['callback_entry']=one(image,route['callback'])
        assert item['callback_entry']['mnemonic']=='push'
        item['edges']=[]
        for address,callee in route['edges']:
            ins=one(image,address)
            assert ins['mnemonic'].startswith('bl') and ins['operands']==f'#0x{callee:x}',ins
            assert one(image,callee)['mnemonic']=='push'
            item['edges'].append(ins);checked.append(ins)
        pop=one(image,route['pop'])
        assert pop['mnemonic']=='bl'
        assert pop['operands'] in ('#0x14b5a4','#0x16a280')
        item['gui_stack_pop_branch']=pop;checked.append(pop)
        item['helper_calls']=[];item['setter_calls']=[]
        for helper,site in zip(route['helper_sites'],route['setter_sites']):
            h=one(image,helper);pre=one(image,site-4);s=one(image,site)
            assert (h['mnemonic'],h['operands'])==('bl','#0x57434')
            assert (pre['mnemonic'],pre['operands'])==('bl','#0xf6764')
            assert (s['mnemonic'],s['operands'])==('bleq','#0x14b850')
            item['helper_calls'].append(h)
            item['setter_calls'].append(s)
            checked += [h,pre,s]
        rows.append(item)
    # Screen 0x1100 uses a wrapper for the same GUI-stack pop.
    wrapper=one(image,0x16a284)
    assert (wrapper['mnemonic'],wrapper['operands'])==('bl','#0x14b5a4')
    # Three routes test a concrete popped GUI code 0x400d6.
    d6_checks=[]
    for literal,comparison,branch in [(0x139714,0x139724,0x13972c),
                                      (0x1702ac,0x1702b0,0x1702b4),
                                      (0x172008,0x17200c,0x172010)]:
        lit=one(image,literal);cmp=one(image,comparison);jump=one(image,branch)
        expected_literal=0x400d0 if literal==0x139714 else 0x400d6
        assert int(lit['literal']['u32'],16)==expected_literal
        assert cmp['operands']==('r0, r0, #6' if literal==0x139714 else 'r0, r1')
        assert (jump['mnemonic'],jump['operands']) in (
            ('beq','#0x13974c'),('bne','#0x1702c8'),('bne','#0x172024'))
        d6_checks.append({'literal':lit,'comparison':cmp,'branch':jump})
    assert image.read(0xc09b5778,8).hex()=='08000000d6000400'
    for a,expected in [(0x57434,('push','{r1, r2, r4, r5, r6, lr}')),
                       (0x57468,('ldrb','r0, [r5, #0xe]')),
                       (0x57474,('ldrh','r0, [r5, #0x10]')),
                       (0x57478,('sub','r0, r0, #2')),
                       (0x5747c,('cmp','r0, #0x1f')),
                       (0xf6764,('cmp','r0, #1')),
                       (0x14b850,('ldr','r1, [pc, #0x91c]')),
                       (0x58f8,('str','r0, [r1]'))]:
        ins=one(image,a)
        assert (ins['mnemonic'],ins['operands'])==expected,ins
        checked.append(ins)
    branches=image.branch_candidates([0x14b850,0x57434])
    positive=[site for route in ROUTES for site in route['setter_sites']]
    assert positive==[0x136fbc,0x13b824,0x13b878,0x16e870,0x170b24,0x173424,0x173478]
    all_setter=[int(x['vma'],16) for x in branches['0x0014b850']]
    assert len(all_setter)==14 and set(positive).issubset(all_setter)
    assert len(branches['0x00057434'])==21
    result={
        'scope':'Five saved screen descriptors and seven direct conditional B=1 routes; runtime descriptor, helper return, original event producer, indirect entry and remote reachability remain open.',
        'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'pair_screen':{'slot':image.span(0x61bb74,4),'id':image.span(pair,4),
                       'callback':image.span(pair+0x414,4)},
        'routes':rows,'screen_1100_pop_wrapper':wrapper,
        'code_400d6_checks':d6_checks,
        'packet_mapping_08_to_400d6':image.span(0xc09b5778,8),
        'common_contract_anchors':checked,
        'direct_branch_census':branches,
        'windows':{
            'screen_b00':image.disasm(0x1396c4,0x139778),
            'screen_f00':image.disasm(0x13bb9c,0x13bc58),
            'screen_1800':image.disasm(0x170258,0x1702dc),
            'screen_1803':image.disasm(0x171fb4,0x17203c),
            'screen_1100':image.disasm(0x174c44,0x174d18),
            'shared_helper':image.disasm(0x57434,0x574c0)+image.disasm(0xf6764,0xf6770),
        },
    }
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(rows)} screen routes; {len(positive)} conditional B=1 sites; {len(checked)} direct anchors')


if __name__=='__main__':main()
