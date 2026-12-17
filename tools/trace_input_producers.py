#!/usr/bin/env python3
"""Bounded, read-only ARM windows for input callback and GUI producer audit."""
import argparse
import json
from pathlib import Path
from trusted_image import Image

RANGES = {
    "table_entry": [(0x1e7c8,0x1e930),(0x1ebf0,0x1ed74),(0x1ee58,0x1ef90),
                    (0x18df50,0x18dfa0),(0x18cba0,0x18cbf0)],
    "gui_stack": [(0x14b490,0x14b610),(0x19da0,0x19e80),(0x1648d0,0x164950)],
    "gui_dispatch": [(0x149990,0x149d00),(0x316aa0,0x316b20)],
    "raw_bridge": [(0x1d5d8,0x1d720),(0x82f38,0x82f90)],
    "stack_producer": [(0x149520,0x14967c),(0x3fdec0,0x3fdf40),(0x1e9a0,0x1e9f0)],
    "gui_xref": [(0x265e0,0x266b0),(0x1327e0,0x132870),(0x149db0,0x149e30),
                 (0x1862a0,0x1862e0)],
    "table_registrations": [(0x571f0,0x572e0),(0x57dc0,0x57eb0),
                            (0xb20f0,0xb21a0),(0x1e930,0x1ea00)],
    "event_maps": [(0xed940,0xeda60),(0x25b60,0x25c30),
                   (0x149250,0x149320),(0x149470,0x149554)],
    "table_wrappers": [(0x18d00,0x18d48),(0x73a50,0x73a94),
                       (0x350360,0x3503a0),(0x3502c0,0x350320),
                       (0x3bd300,0x3bd354),(0x126160,0x1261a0),
                       (0x18f620,0x18f658),(0xb21d0,0xb2210)],
    "table_more_sources": [(0x58554,0x585f4),(0x6edd0,0x6ee44),
                           (0x1ecf8,0x1ee10)],
    "table_callbacks": [(0x1eb18,0x1ebf0),(0x6ecb0,0x6ed48),
                        (0x56fc8,0x56ff0),(0x58220,0x58250),
                        (0x58530,0x58550),(0xb2090,0xb20bc),
                        (0xf870,0xf8b0)],
    "stack_increment": [(0xef4ec,0xef4fc)],
}

def main():
    p=argparse.ArgumentParser()
    p.add_argument('group',choices=RANGES)
    p.add_argument('output',type=Path)
    a=p.parse_args()
    if a.output.exists(): p.error('refusing overwrite')
    img=Image()
    result={'group':a.group,'ranges':[],'canonical_manifest':str(img.directory/'MANIFEST.json')}
    for start,end in RANGES[a.group]:
        result['ranges'].append({'start':hex(start),'end':hex(end),'rows':img.disasm(start,end)})
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    for block in result['ranges']:
        print('\nRANGE',block['start'])
        for row in block['rows']:
            lit=row.get('literal')
            print(row['vma'],row['bytes_hex'],row['mnemonic'],row['operands'],
                  'literal='+lit['u32'] if lit else '')

if __name__=='__main__': main()
