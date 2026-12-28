"""The public record export must not reveal private input/output bodies."""
import gzip
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('exports', ROOT / 'audits/evidence/tools/export_records.py')
exports = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exports)

ag_spec = importlib.util.spec_from_file_location(
    'ag_exports', ROOT / 'audits/evidence/tools/export_antigravity_records.py'
)
ag_exports = importlib.util.module_from_spec(ag_spec)
ag_spec.loader.exec_module(ag_exports)


class ExportIntegrity(unittest.TestCase):
    def test_round_trip_and_body_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            source, dest = Path(directory) / 'original.jsonl', Path(directory) / 'export.jsonl.gz'
            rows = [
                {'type': 'session_meta', 'timestamp': '2026-11-20T00:00:00Z', 'payload': {'id': 'fixture'}},
                {'type': 'response_item', 'payload': {'type': 'custom_tool_call', 'name': 'exec',
                 'call_id': 'call_example', 'input': 'SECRET_IN_CALL /private/location'}},
                {'type': 'response_item', 'payload': {'type': 'custom_tool_call_output',
                 'call_id': 'call_example', 'output': 'SECRET_IN_RESULT'}},
                {'type': 'response_item', 'payload': {'type': 'message', 'role': 'user',
                 'content': [{'text': 'Use the MIT snapshot, keep upstream black-box. SECRET_IN_MESSAGE'}]}},
                {'type': 'response_item', 'payload': {'type': 'reasoning', 'summary': 'SECRET_IN_REASONING'}},
            ]
            source.write_bytes(b''.join(exports.encode(r) for r in rows))
            receipt = exports.export(source, dest, 'fixture', 'implementation')
            self.assertEqual(exports.verify(source, dest, receipt), 5)
            data = gzip.decompress(dest.read_bytes())
            self.assertNotIn(b'SECRET', data)
            self.assertNotIn(b'/private/location', data)
            self.assertIn(b'upstream-black-box', data)
            original = dest.read_bytes()
            dest.write_bytes(original + b'corruption')
            with self.assertRaises(AssertionError):
                exports.verify(source, dest, receipt)
            dest.write_bytes(original)
            source.write_bytes(source.read_bytes().replace(b'SECRET_IN_RESULT', b'CHANGED_RESULT'))
            with self.assertRaises(AssertionError):
                exports.verify(source, dest, receipt)

    def test_partial_record_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            source, dest = Path(directory) / 'original', Path(directory) / 'export'
            source.write_bytes(b'{"type":"session_meta","payload":{"id":"fixture"}}')
            with self.assertRaises(AssertionError):
                exports.export(source, dest, 'fixture', 'implementation')

    def test_antigravity_round_trip_prefix_and_body_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            source, dest = Path(directory) / 'transcript_full.jsonl', Path(directory) / 'ag.jsonl.gz'
            rows = [
                {'type': 'USER_INPUT', 'source': 'USER_EXPLICIT', 'step_index': 1,
                 'created_at': '2026-12-27T00:00:01Z',
                 'content': 'Follow MIT baseline 98c59bb. SECRET_USER_BODY'},
                {'type': 'PLANNER_RESPONSE', 'source': 'MODEL', 'step_index': 2,
                 'created_at': '2026-12-27T00:00:02Z',
                 'thinking': 'SECRET_THINKING',
                 'tool_calls': [{'name': 'run_command', 'args': {'CommandLine': 'echo SECRET_ARG'}}]},
                {'type': 'GENERIC', 'source': 'SYSTEM', 'step_index': 3,
                 'created_at': '2026-12-27T00:00:03Z', 'content': 'SECRET_TOOL_OUTPUT'},
                {'type': 'SYSTEM_MESSAGE', 'source': 'SYSTEM', 'step_index': 4,
                 'created_at': '2026-12-27T00:00:04Z', 'content': 'SECRET_SYS'},
                {'type': 'CHECKPOINT', 'source': 'SYSTEM', 'step_index': 5,
                 'created_at': '2026-12-27T00:00:05Z', 'content': 'SECRET_CKPT'},
                {'type': 'USER_INPUT', 'source': 'USER_EXPLICIT', 'step_index': 6,
                 'created_at': '2026-12-27T00:00:06Z', 'content': 'AFTER_BOUNDARY'},
            ]
            source.write_bytes(b''.join(ag_exports.encode(r) for r in rows))
            receipt = ag_exports.export(
                source, dest, 'ag-fixture', 'implementation', max_records=5, role_label='Coordinator'
            )
            self.assertEqual(receipt['original_record_boundary'], [1, 5])
            self.assertEqual(ag_exports.verify(source, dest, receipt), 5)
            data = gzip.decompress(dest.read_bytes())
            self.assertNotIn(b'SECRET', data)
            self.assertNotIn(b'AFTER_BOUNDARY', data)
            self.assertIn(b'mit-baseline', data)
            projected = [json.loads(line) for line in data.splitlines()]
            self.assertTrue(all(set(row) <= ag_exports.ALLOWED_KEYS for row in projected))
            self.assertEqual(projected[1]['tool'], 'run_command')
            original = dest.read_bytes()
            dest.write_bytes(original + b'tamper')
            with self.assertRaises(AssertionError):
                ag_exports.verify(source, dest, receipt)
            dest.write_bytes(original)
            source.write_bytes(source.read_bytes().replace(b'SECRET_TOOL_OUTPUT', b'MUTATED'))
            with self.assertRaises(AssertionError):
                ag_exports.verify(source, dest, receipt)


if __name__ == '__main__':
    unittest.main()
