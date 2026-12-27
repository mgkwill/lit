"""Verify the 2026-12-27 Antigravity evidence archive addendum (`748922b..983aad3`).

Pass `--originals <brain_dir>` to additionally verify byte-for-byte prefix
reproduction and commit-SHA receipts against unaltered local transcripts.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess

from export_antigravity_records import ALLOWED_KEYS, verify

FORBIDDEN_RE = re.compile(
    r'(?:gh[opusr]_|github_pat_)[A-Za-z0-9]{15,}|-----BEGIN .*PRIVATE KEY|/Users/|10\.10\.'
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--originals',
        type=Path,
        help='Directory containing <session_id>/.system_generated/logs/transcript_full.jsonl',
    )
    args = parser.parse_args()

    base = Path(__file__).resolve().parents[1]
    repo = base.parents[1]
    manifest = json.loads((base / 'manifest-2026-12-27.json').read_text(encoding='utf-8'))

    prior_boundary = manifest['prior_archive_projected_boundary']
    range_base = manifest['commit_range_base']
    source_boundary = manifest['source_boundary']

    # Verify zero silent gap between the preserved 2026-11-21 archive and PR #2.
    expected_gap = subprocess.check_output(
        ['git', 'rev-list', f'{prior_boundary}..{range_base}'],
        cwd=repo,
        text=True,
    ).splitlines()
    recorded_gap = [item['commit'] for item in manifest['external_uncovered_commits']]
    assert len(recorded_gap) == len(set(recorded_gap)), 'Duplicate commits in external_uncovered_commits'
    assert set(expected_gap) == set(recorded_gap), (
        f'Gap mismatch: expected {len(expected_gap)}, recorded {len(recorded_gap)}'
    )

    # Verify exact coverage of all commits in range_base..source_boundary.
    commits = json.loads((base / manifest['commit_record_index']).read_text(encoding='utf-8'))
    expected_commits = subprocess.check_output(
        ['git', 'rev-list', f'{range_base}..{source_boundary}'],
        cwd=repo,
        text=True,
    ).splitlines()
    commit_shas = [entry['commit'] for entry in commits]
    assert len(commit_shas) == len(set(commit_shas)), 'Duplicate commits in commit record index'
    assert set(expected_commits) == set(commit_shas), (
        f'Commit coverage mismatch: expected {len(expected_commits)}, got {len(commit_shas)}'
    )

    exported_rows = {}
    original_lines = {}
    total_records = 0

    for receipt in manifest['sessions']:
        archive = (base / receipt['export_file']).resolve()
        archive.relative_to(base)
        packed = archive.read_bytes()
        assert len(packed) == receipt['export_bytes'], receipt['export_file']
        assert hashlib.sha256(packed).hexdigest() == receipt['export_sha256'], receipt['export_file']
        data = gzip.decompress(packed)
        assert hashlib.sha256(data).hexdigest() == receipt['uncompressed_sha256'], receipt['export_file']
        rows = [json.loads(line) for line in data.splitlines()]
        assert len(rows) == receipt['original_records'], receipt['export_file']
        assert [row['record'] for row in rows] == list(range(1, len(rows) + 1)), receipt['export_file']
        assert all(set(row) <= ALLOWED_KEYS for row in rows), receipt['export_file']
        assert all(row['redaction'] == 'body-withheld' for row in rows), receipt['export_file']
        sid = receipt['session_id']
        exported_rows[sid] = rows
        total_records += len(rows)

        if args.originals:
            original = args.originals / sid / '.system_generated/logs/transcript_full.jsonl'
            verify(original, archive, receipt)
            raw_lines = original.read_bytes().splitlines(keepends=True)[: receipt['original_records']]
            original_lines[sid] = raw_lines

    assert total_records == manifest['original_records'], (total_records, manifest['original_records'])

    # Validate every commit-to-record pointer against exported rows (and raw originals if supplied).
    for entry in commits:
        refs = entry['records']
        assert refs, f'No evidence records for commit {entry["commit"]}'
        short_sha = entry['commit'][:7]
        for ref in refs:
            sid = ref['session_id']
            line_num = ref['line']
            assert sid in exported_rows, f'Unknown session {sid} for commit {short_sha}'
            rows = exported_rows[sid]
            assert 1 <= line_num <= len(rows), f'Out-of-range line {line_num} in {sid}'
            row = rows[line_num - 1]
            assert row['utc'] == ref['utc'], f'UTC mismatch for {short_sha} at {sid}:{line_num}'
            assert row['sha256'] == ref['sha256'], f'SHA-256 mismatch for {short_sha} at {sid}:{line_num}'
            if args.originals:
                raw_line = original_lines[sid][line_num - 1]
                assert hashlib.sha256(raw_line).hexdigest() == ref['sha256']
                assert short_sha.encode('ascii') in raw_line, (
                    f'Commit {short_sha} not found in raw line {sid}:{line_num}'
                )

    # Scan public metadata/docs for forbidden private patterns.
    scan_paths = [
        base / 'manifest-2026-12-27.json',
        base / 'commit-records-2026-12-27.json',
        base / 'README-2026-12-27.md',
        repo / 'audits/provenance-2026-12-27.md',
    ]
    for path in scan_paths:
        text = path.read_text(encoding='utf-8')
        assert not FORBIDDEN_RE.search(text), f'Forbidden private pattern found in {path}'

    print(
        json.dumps(
            {
                'sessions': len(manifest['sessions']),
                'records': total_records,
                'commits_covered': len(commits),
                'external_uncovered_commits': len(recorded_gap),
                'export_hashes': 'passed',
                'original_reproduction': 'passed' if args.originals else 'not requested',
                'commit_record_links': 'passed' if args.originals else 'index-verified',
            }
        )
    )


if __name__ == '__main__':
    main()
