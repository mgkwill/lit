"""Create minimized, hash-bound Antigravity session exports without exposing bodies.

Inputs are private frozen `transcript_full.jsonl` files. This is evidence
processing, never a source input for OpenLit implementation. Exports follow the
same strict allowlist checked by `audits/privacy/verify_sanitized_history.py`,
and manifests contain no original local paths.
"""
import argparse
import collections
import gzip
import hashlib
import json
from pathlib import Path
import re

POLICIES = {
    'mit-baseline': r'98c59bb|MIT.baseline|MIT snapshot',
    'upstream-black-box': r'black.box|post.MIT',
    'publication-approval': r'ask.{0,30}publish|before publishing',
}

ALLOWED_KEYS = frozenset({
    'record',
    'utc',
    'type',
    'sha256',
    'payload_type',
    'redaction',
    'role',
    'policy_mentions',
    'tool',
    'call_id',
    'input_sha256',
})


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(data):
    return (json.dumps(data, sort_keys=True, ensure_ascii=True) + '\n').encode()


def safe_atom(value):
    if isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_./:-]{1,160}', value):
        return value
    return None


def _policy_mentions(text):
    return [name for name, regex in POLICIES.items() if re.search(regex, text, re.I)]


def project(raw, number):
    record = json.loads(raw)
    kind = record.get('type')
    result = {
        'record': number,
        'utc': record.get('created_at'),
        'type': safe_atom(kind),
        'sha256': digest(raw),
        'payload_type': safe_atom(record.get('source')),
        'redaction': 'body-withheld',
    }
    # Only fixed structural fields are exported. Never export message bodies,
    # thinking text, tool arguments/outputs, private paths, URLs, or tokens.
    if kind == 'USER_INPUT':
        result['role'] = 'user'
        content = record.get('content')
        if isinstance(content, str):
            result['policy_mentions'] = _policy_mentions(content)
    elif kind == 'PLANNER_RESPONSE':
        result['role'] = 'assistant'
        content = record.get('content')
        if isinstance(content, str):
            result['policy_mentions'] = _policy_mentions(content)
        tool_calls = record.get('tool_calls')
        if isinstance(tool_calls, list) and tool_calls:
            first = tool_calls[0] if isinstance(tool_calls[0], dict) else {}
            first_name = first.get('name')
            if len(tool_calls) == 1:
                result['tool'] = safe_atom(first_name)
            elif isinstance(first_name, str):
                result['tool'] = safe_atom(f'{first_name}:{len(tool_calls)}')
            result['input_sha256'] = digest(encode(tool_calls))
    elif kind in ('GENERIC', 'SYSTEM_MESSAGE', 'CHECKPOINT'):
        result['role'] = 'system'
        step_index = record.get('step_index')
        if isinstance(step_index, int):
            result['call_id'] = safe_atom(str(step_index))
    assert set(result) <= ALLOWED_KEYS, f'Unexpected projected keys: {set(result) - ALLOWED_KEYS}'
    return result


def export(
    source,
    destination,
    session,
    classification,
    *,
    max_records=None,
    original_name=None,
    role_label=None,
    export_file=None,
):
    raw = source.read_bytes()
    lines = raw.splitlines(keepends=True)
    if max_records is not None:
        assert 1 <= max_records <= len(lines), f'Invalid max_records {max_records} for {len(lines)} lines'
        lines = lines[:max_records]
    assert lines and all(line.endswith(b'\n') for line in lines), 'Incomplete JSONL boundary'
    prefix_bytes = b''.join(lines)
    rows = [project(line, i) for i, line in enumerate(lines, 1)]
    data = b''.join(encode(row) for row in rows)
    packed = gzip.compress(data, mtime=0)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(packed)
    receipt = {
        'session_id': session,
        'classification': classification,
        'original_name': original_name or f'{session}-transcript_full.jsonl',
        'original_record_boundary': [1, len(lines)],
        'original_records': len(lines),
        'original_bytes': len(prefix_bytes),
        'original_sha256': digest(prefix_bytes),
        'first_utc': rows[0]['utc'],
        'last_utc': rows[-1]['utc'],
        'export_file': export_file or destination.name,
        'export_bytes': len(packed),
        'export_sha256': digest(packed),
        'uncompressed_sha256': digest(data),
        'record_types': dict(collections.Counter(row['type'] for row in rows)),
        'redactions': {'body-withheld': len(rows)},
    }
    if role_label is not None:
        receipt['role_label'] = role_label
    return receipt


def verify(source, destination, receipt):
    lines = source.read_bytes().splitlines(keepends=True)
    expected_count = receipt['original_records']
    assert len(lines) >= expected_count, 'Original transcript shorter than recorded boundary'
    prefix_lines = lines[:expected_count]
    assert all(line.endswith(b'\n') for line in prefix_lines), 'Incomplete JSONL boundary'
    prefix_bytes = b''.join(prefix_lines)
    packed = destination.read_bytes()
    assert digest(prefix_bytes) == receipt['original_sha256']
    assert len(prefix_bytes) == receipt['original_bytes']
    assert len(packed) == receipt['export_bytes']
    assert digest(packed) == receipt['export_sha256']
    data = gzip.decompress(packed)
    assert digest(data) == receipt['uncompressed_sha256']
    assert data == b''.join(encode(project(line, i)) for i, line in enumerate(prefix_lines, 1))
    return len(prefix_lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--session', required=True)
    parser.add_argument('--classification', required=True)
    parser.add_argument('--max-records', type=int)
    parser.add_argument('--original-name')
    parser.add_argument('--role-label')
    parser.add_argument('--export-file')
    args = parser.parse_args()
    receipt = export(
        args.source,
        args.destination,
        args.session,
        args.classification,
        max_records=args.max_records,
        original_name=args.original_name,
        role_label=args.role_label,
        export_file=args.export_file,
    )
    verify(args.source, args.destination, receipt)
    print(json.dumps(receipt, indent=2))


if __name__ == '__main__':
    main()
