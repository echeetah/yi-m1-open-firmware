#!/usr/bin/env python3
"""Light final integrity check; does not rerun firmware, solvers or model checking."""
import json
import re
from pathlib import Path
from trusted_image import Image, OPEN, ROOT, sha


def main():
    im=Image(); out=OPEN/'evidence/directive-p0'; checks=[]
    manifest=im.manifest
    for name,digest in manifest['sources'].items():
        assert sha((ROOT/name).read_bytes())==digest,name
        checks.append(name)
    matrix=json.loads((out/'audit-matrix.json').read_text())
    p=out/matrix['evidence']; assert sha(p.read_bytes())==matrix['evidence_sha256']
    data=json.loads(p.read_text());assert len(matrix['audit16'])==18 and len(matrix['audit15'])==41
    assert sha((OPEN/'tools/revalidate_foundation.py').read_bytes())==data['script_sha256']
    assert len(data['http'])==45 and len(data['gatt'])==12
    formats=json.loads((out/'format-oracles.json').read_text())
    assert sha((OPEN/'tools/trusted_format_oracles.py').read_bytes())==formats['source_sha256']
    assert len(formats['formats'])==9 and sum(not r['legacy_same_offset_valid'] for r in formats['formats'])==6
    sums=json.loads((OPEN/'evidence/directive-p1/sum-checks.json').read_text())
    assert sha((OPEN/'tools/check_update_sum.py').read_bytes())==sums['checker_sha256']
    assert not sums['hardware_validation'] and not sums['executed_original_instructions']
    assert not sums['signature_absence_proved'] and not sums['full_acceptance_path_proved']
    assert len(sums['loops'])==2 and len(sums['envelopes'])==4
    for r in sums['loops']: assert im.read(int(r['vma'],16),r['length']).hex()==r['bytes_hex']
    pair=json.loads((OPEN/'evidence/directive-p2/contract.json').read_text())
    assert sha((OPEN/'tools/accessibility_contract.py').read_bytes())==pair['source_sha256']
    assert not pair['hardware_validation'] and not pair['ready_to_flash'] and len(pair['truth_table'])==6
    docs=['FOUNDATION_REVALIDATION_RU.md','UPDATER_VERIFICATION_RU.md','ACCESSIBILITY_OFFLINE_RU.md',
          'MASTER_STATUS_RU.md','CAPABILITIES_REGISTRY_RU.md']
    links=0
    for name in docs:
        path=OPEN/'research'/name;body=path.read_text()
        assert 'Критика собственного вывода' in body
        for link in re.findall(r'\]\(([^)]+)\)',body):
            if '://'in link or link.startswith('#'): continue
            assert (path.parent/link.split('#')[0]).resolve().exists(),(name,link)
            links+=1
    records=[];inventory=[]
    for scope in ('directive-p0','directive-p1','directive-p2'):
        directory=OPEN/'evidence'/scope
        for p in sorted(directory.rglob('*')):
            if not p.is_file() or p.name in ('pass-audit.json','MANIFEST.json','final-audit-run.json'):continue
            inventory.append(dict(path=str(p.relative_to(ROOT)),bytes=p.stat().st_size,sha256=sha(p.read_bytes())))
            if p.name.endswith('-run.json') or '-run-v'in p.name:
                r=json.loads(p.read_text())
                if 'limits'in r:
                    assert r['status']!='running',str(p)
                    if r['status']=='completed':
                        assert r['peak_rss_bytes']<=r['limits']['sampled_rss_mib']*1024**2
                    records.append(dict(path=str(p.relative_to(ROOT)),status=r['status'],
                                        cpu_seconds=r.get('cpu_seconds_used'),rss_bytes=r.get('peak_rss_bytes')))
    for p in [OPEN/'tools'/n for n in ('run_low_resource.py','build_trusted.py','trusted_image.py',
        'trusted_format_oracles.py','revalidate_foundation.py','foundation_matrix.py',
        'trace_update_verifier.py','check_update_sum.py','accessibility_contract.py','verify_directive_pass.py')]+[OPEN/'research'/n for n in docs]:
        inventory.append(dict(path=str(p.relative_to(ROOT)),bytes=p.stat().st_size,sha256=sha(p.read_bytes())))
    result=dict(status='first_directive_pass_integrity_verified',scope='P0 decoder impact + two local updater loops + partial accessibility',
        audit16_items=18,audit15_items=41,structurally_valid_WAV=9,updater_sum_loops=2,
        original_verifier_executed=False,signature_absence_proved=False,hardware_validation=False,
        directive_fully_completed=False,remaining_priorities=[1,2,3,4],
        checked_links=links,run_records=records,source_and_evidence_files=len(inventory),
        peak_completed_run_rss_bytes=max(r['rss_bytes'] for r in records if r['status']=='completed'),
        errors=[])
    with (out/'pass-audit.json').open('x') as f:json.dump(result,f,indent=2)
    with (out/'MANIFEST.json').open('x') as f:json.dump(dict(scope=result['scope'],files=inventory),f,indent=2)
    print(json.dumps({k:v for k,v in result.items() if k!='run_records'}))


if __name__=='__main__':main()
