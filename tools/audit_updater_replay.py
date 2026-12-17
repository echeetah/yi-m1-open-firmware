#!/usr/bin/env python3
"""Audit immutable replay records and their producer/resource provenance.

Reads evidence; does not re-execute ARM code or modify a firmware image.
"""
import hashlib
import json
from pathlib import Path
import struct
from datetime import datetime, timezone

from m1fw.container import parse_container
from trusted_image import ROOT, OPEN, sha

BASE = OPEN/'evidence/directive-p1-replay'
BIN = ROOT/'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'
EXPECTED_BIN_SHA = '360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2'
CASES = {'factory':0, 'main-stale':0xffffffff, 'main-fixed':0,
         'nd1-stale':0xffffffff, 'nd1-fixed':0, 'same-sum-main':0}


def read(path):
    return json.loads(path.read_text())


def resource(name, *, expected_exit=0):
    outer = read(BASE/(name+'-run.json'))
    samples = [json.loads(line) for line in (BASE/name/'headroom.jsonl').read_text().splitlines()]
    assert samples and all(s['allowed'] and not s['stop_reasons'] for s in samples)
    assert outer['status'] == ('completed' if expected_exit==0 else 'stopped_or_failed_no_conclusion')
    assert outer['exit_code'] == expected_exit
    assert outer['peak_rss_bytes'] < 256*1024**2
    assert outer['elapsed_seconds'] < 120
    assert samples[-1]['cumulative_swapouts_pages'] == samples[0]['cumulative_swapouts_pages']
    assert min(s['free_inactive_speculative_bytes'] for s in samples) >= (3072+256)*1024**2
    assert all(s['memory_pressure_reported_percent'] >= 35 for s in samples)
    assert all(s['thermal_telemetry_available'] for s in samples)
    return dict(cpu_seconds=outer['cpu_seconds_used'],wall_seconds=outer['elapsed_seconds'],
                peak_rss_mib=outer['peak_rss_bytes']/1024**2,
                min_reclaim_indicator_mib=min(s['free_inactive_speculative_bytes'] for s in samples)/1024**2,
                min_pressure_reported_percent=min(s['memory_pressure_reported_percent'] for s in samples),
                swapout_delta_pages=0, samples=len(samples))


def main():
    raw = BIN.read_bytes()
    assert sha(raw) == EXPECTED_BIN_SHA
    sections = parse_container(raw)
    byid = {s.section_id:s for s in sections}
    assert len(sections) == 4 and set(byid) == {None,'ND1','IPL','PTBL'}
    manifest_sha = sha((OPEN/'derived/trusted/MANIFEST.json').read_bytes())
    producer_paths = [OPEN/'tools/replay_update_verifier.py',
                      BASE/'producers/replay_update_verifier_v1.py',
                      BASE/'producers/replay_update_verifier_v2.py']
    producers = {sha(p.read_bytes()):str(p.relative_to(OPEN)) for p in producer_paths}
    assert len(producers) == 3
    rows = []
    for cpu in ('946','926'):
        for case, wanted in CASES.items():
            name = case+'-'+cpu
            d = read(BASE/name/'result.json')
            assert d['cpu'] == cpu and d['scenario'] == case
            assert d['entry'] == '0x0010f940' and d['terminal_pc'] == '0x00001000'
            assert d['returned'] and d['r0'] == wanted
            assert d['input_sha256'] == d['input_after_sha256']
            assert d['error'] is None and not d['invalid_memory'] and not d['stops']
            assert d['helpers_substituted'] == [] and d['original_instruction_bytes_modified'] is False
            assert d['trusted_manifest_sha256'] == manifest_sha and d['tool_sha256'] in producers
            assert d['unicorn_version'] == '2.1.4'
            if case == 'factory': assert d['input_sha256'] == EXPECTED_BIN_SHA and not d['edits']
            else: assert d['input_sha256'] != EXPECTED_BIN_SHA and d['edits']
            if wanted == 0:
                words = d['output_words'];input_base=0x4554500c
                assert words[1] == byid[None].declared_length
                for index, section in ((2,byid['PTBL']),(10,byid['ND1']),(20,byid['IPL'])):
                    assert words[index] == input_base+section.body_offset
                    assert words[index+1] == section.declared_length
            res = resource(name)
            assert res['cpu_seconds'] < 20
            rows.append(dict(name=name,classification='original verifier returned',r0=d['r0'],
                             input_sha256=d['input_sha256'],producer_sha256=d['tool_sha256'],resources=res))
    assert all(next(x for x in rows if x['name']==case+'-946')['r0'] ==
               next(x for x in rows if x['name']==case+'-926')['r0'] for case in CASES)

    boundaries=[]
    for name, wanted_pc in (('wrapper-boundary-946','0x3122b4'),
                            ('wrapper-boundary-926','0x3122b4'),
                            ('wrapper-semaphore-946','0x2334b4')):
        d=read(BASE/name/'result.json')
        assert not d['returned'] and d['entry']=='0x0010fe50'
        assert d['terminal_pc'] == '0x00'+wanted_pc[2:]
        assert len(d['stops'])==1 and d['stops'][0]['pc']==wanted_pc
        assert d['error'] is None and not d['invalid_memory']
        assert d['input_sha256']==d['input_after_sha256']==EXPECTED_BIN_SHA
        assert d['tool_sha256'] in producers and d['trusted_manifest_sha256']==manifest_sha
        res=resource(name)
        assert res['cpu_seconds']<20
        boundaries.append(dict(name=name,classification='stopped BEFORE target instruction',
                               terminal_pc=d['terminal_pc'],resources=res))

    pt=read(BASE/'ptbl-comparator-v2/result.json')
    body=byid['PTBL'].body
    assert pt['original_bin_sha256']==EXPECTED_BIN_SHA and pt['trusted_manifest_sha256']==manifest_sha
    assert pt['tool_sha256']==sha((OPEN/'tools/replay_ptbl_compare.py').read_bytes())
    assert pt['ptbl_body_sha256']==sha(body) and pt['ptbl_body_offset']==byid['PTBL'].body_offset
    assert (pt['ptbl_body_length'],pt['record_count'],pt['compared_header_bytes'],pt['compared_entry_bytes'])==(4096,13,12,312)
    assert (pt['magic'],pt['version'])==('0x49455040',1)
    assert pt['original_entry_bytes']['bytes_hex']==(OPEN/'derived/trusted/text.decompressed').read_bytes()[0x232b48:0x232b4c].hex()
    expected_pt={'factory':0,'entry-byte':0xffffffff,'count-word':0xffffffff,
                 'tail-outside-comparison':0}
    assert len(pt['results'])==8
    for cpu in ('946','926'):
        for case, value in expected_pt.items():
            row=next(x for x in pt['results'] if x['cpu']==cpu and x['case']==case)
            assert row['r0']==value and row['returned'] and row['terminal_pc']=='0x1000'
            assert row['direct_entry']=='0x234b48' and row['error'] is None
            assert row['input_unchanged'] and row['resident_unchanged'] and not row['invalid_memory']
    pt_res=resource('ptbl-comparator-v2')
    assert pt_res['cpu_seconds']<20

    failed=read(BASE/'wrapper-factory-946/result.json')
    assert not failed['returned'] and failed['terminal_pc']=='0x002334d4'
    assert 'CPU time limit exceeded' in failed['error'] and not failed['stops']
    assert failed['input_sha256']==failed['input_after_sha256']==EXPECTED_BIN_SHA
    fail_res=resource('wrapper-factory-946',expected_exit=2)
    assert fail_res['cpu_seconds']>20  # C-engine signal delivery can overshoot a soft CPU cap.

    result=dict(generated_utc=datetime.now(timezone.utc).isoformat(),
                scope='offline execution of original verifier and isolated PTBL comparator; no device boot/write',
                original_bin_sha256=EXPECTED_BIN_SHA,trusted_manifest_sha256=manifest_sha,
                producer_hashes=producers,verifier_cases=rows,
                positive_verifier_count=len(rows),positive_boundary_count=len(boundaries),
                boundary_records=boundaries,ptbl_unit=dict(results=pt['results'],resources=pt_res),
                negative_probe=dict(name='wrapper-factory-946',status='CPU stop in RTOS semaphore loop; no full wrapper return',
                                    terminal_pc=failed['terminal_pc'],resources=fail_res),
                soft_cpu_limit_caveat=f"negative probe used {fail_res['cpu_seconds']:.2f} CPU seconds despite 20-second requested signal limit; positive runs stayed below 20",
                hardware_validation=False)
    path=BASE/'replay-audit.json'
    if path.exists():raise FileExistsError(path)
    path.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(verifier_cases=len(rows),boundaries=len(boundaries),ptbl_cases=len(pt['results']),
                          min_reclaim_mib=min(x['resources']['min_reclaim_indicator_mib'] for x in rows))))


if __name__=='__main__':main()
