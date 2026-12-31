"""Verify the two gap ranges. Optional original records must be uncompressed UUID.jsonl."""
import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import uuid

BASE = Path(__file__).resolve().parents[1]
RANGES = [('db4b953', '748922b'), ('983aad3', '8335981')]


def git(*args):
    return subprocess.check_output(['git', *args], cwd=BASE, text=True).strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def project(raw, number):
    record = json.loads(raw)
    utc = record.get('timestamp') or record['created_at']
    parsed = datetime.fromisoformat(utc.replace('Z', '+00:00'))
    assert parsed.tzinfo
    return dict(record=number, utc=parsed.astimezone(timezone.utc).isoformat(),
                sha256=digest(raw), redaction='body-withheld')


def verify(originals=None):
    manifest = json.loads((BASE / 'manifest-2026-12-31.json').read_text())
    projection = json.loads((BASE.parent / 'privacy/history-map.json').read_text())
    expected = [commit for a, b in RANGES for commit in git('rev-list', '--reverse', a+'..'+b).split()]
    assert manifest['ranges'] == [[git('rev-parse', a), git('rev-parse', b)] for a,b in RANGES]
    assert len(expected) == len(set(expected)) == 21
    seen, count = [], 0
    for session in manifest['sessions']:
        sid = session['session_id']
        assert str(uuid.UUID(sid)) == sid
        kind = session['classification']
        assert kind in ('implementation', 'provenance-audit')
        path = BASE / kind / '2026-12-31' / (sid+'.jsonl.gz')
        data = path.read_bytes()
        assert digest(data) == session['export_sha256']
        rows = [json.loads(line) for line in gzip.decompress(data).splitlines()]
        start, end = session['original_record_boundary']
        assert len(rows) == end-start+1
        assert (rows[0]['utc'], rows[-1]['utc']) == (session['first_utc'], session['last_utc'])
        for n, row in enumerate(rows, start):
            assert set(row) == {'record','utc','sha256','redaction'}
            assert row['record'] == n and row['redaction'] == 'body-withheld'
            assert len(bytes.fromhex(row['sha256'])) == 32
        count += len(rows)
        if originals:
            source = (originals / (sid+'.jsonl')).read_bytes().splitlines(keepends=True)[:end]
            assert digest(b''.join(source)) == session['original_prefix_sha256']
            assert digest(b''.join(source[start-1:])) == session['original_sha256']
            assert rows == [project(raw,n) for n,raw in enumerate(source[start-1:],start)]
        for link in session['links']:
            sha, line = link['commit'], link['record']
            assert start <= line <= end
            original = projection['original_head'] if sha == projection['projected_head'] else sha
            assert link['original_commit'] == original
            if originals:
                assert original[:7].encode() in source[line-1]
            seen.append(sha)
    assert seen == expected
    print(f'Checked {len(seen)} commits and {count} minimized records. Original verification: {bool(originals)}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--originals', type=Path)
    verify(parser.parse_args().originals)
