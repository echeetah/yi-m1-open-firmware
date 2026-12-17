#!/usr/bin/env python3
"""Make a one-time SHA-256 inventory of this replay and its updated reports."""
import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone

ROOT=Path(__file__).resolve().parents[2]
OPEN=ROOT/'open-firmware'
BASE=OPEN/'evidence/directive-p1-replay'
OLD=OPEN/'evidence/directive-p0/MANIFEST.json'
BIN=ROOT/'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'


def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    prior=json.loads(OLD.read_text())
    indexed={row['path']:row for row in prior['files']}
    for name in ('UPDATER_VERIFICATION_RU.md','MASTER_STATUS_RU.md'):
        original=BASE/'prior-reports'/name
        row=indexed['open-firmware/research/'+name]
        assert original.stat().st_size==row['bytes'] and sha(original)==row['sha256']
    assert sha(BIN)=='360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2'
    assert json.loads((BASE/'replay-audit.json').read_text())['positive_verifier_count']==12
    selected=[p for p in BASE.rglob('*') if p.is_file() and p.name!='MANIFEST.json']
    selected += [OPEN/'tools'/name for name in ('system_headroom.py','replay_update_verifier.py',
                  'replay_ptbl_compare.py','audit_updater_replay.py','freeze_updater_replay.py')]
    selected += [OPEN/'research'/name for name in ('UPDATER_VERIFICATION_RU.md',
                  'UPDATER_EXECUTION_RU.md','MASTER_STATUS_RU.md')]
    selected += [OPEN/'README.md', ROOT/'agent-tasks/OPEN_SOURCE_PROGRESS_LOG.md']
    rows=[dict(path=str(p.relative_to(ROOT)),bytes=p.stat().st_size,sha256=sha(p))
          for p in sorted(set(selected))]
    result=dict(created_utc=datetime.now(timezone.utc).isoformat(),
                scope='snapshot of updater replay evidence and updated reports; no firmware bytes embedded',
                original_bin_sha256=sha(BIN),
                prior_manifest_sha256=sha(OLD),
                historical_reports_match_prior_manifest=True,
                files=rows)
    dest=BASE/'MANIFEST.json'
    with dest.open('x') as f:f.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(file_count=len(rows),prior_reports_verified=2,manifest=str(dest))))


if __name__=='__main__':main()
