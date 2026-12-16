import importlib.util
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
CLIENT_PATH = os.path.join(ROOT, 'ac-bridge.py')
VECTORS_PATH = os.path.join(ROOT, 'conformance', 'ac-nexus-1-vectors.json')

spec = importlib.util.spec_from_file_location('ac_bridge_conformance', CLIENT_PATH)
ac_bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ac_bridge)


class TestAcNexus1Conformance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(VECTORS_PATH, 'r', encoding='utf-8') as f:
            cls.vectors = json.load(f)

    def test_vectors_metadata(self):
        self.assertEqual(self.vectors['protocol'], 'AC-NEXUS/1')
        self.assertGreaterEqual(len(self.vectors['roundtrip_vectors']), 6)
        self.assertGreaterEqual(len(self.vectors['reject_vectors']), 5)

    def test_roundtrip_conformance_vectors(self):
        for vec in self.vectors['roundtrip_vectors']:
            vid = vec['id']
            inp = vec['input']
            exp = vec['expected']
            with self.subTest(vector=vid):
                wrapped = ac_bridge.format_nexus_envelope(
                    inp['from'],
                    inp['to'],
                    inp['msg_id'],
                    inp['body'],
                    kind=inp.get('kind', 'task'),
                    reply_to=inp.get('reply_to'),
                    sent_at=inp.get('sent_at'),
                )
                lines = wrapped.split('\n')
                self.assertEqual(lines[0], ac_bridge.ENVELOPE_BEGIN)
                self.assertEqual(sum(1 for l in lines if l == ac_bridge.ENVELOPE_BEGIN), 1)
                self.assertEqual(sum(1 for l in lines if l == ac_bridge.ENVELOPE_BODY_SEP), 1)
                self.assertEqual(sum(1 for l in lines if l == ac_bridge.ENVELOPE_END), 1)

                for required in exp.get('wrapped_must_contain', []):
                    self.assertIn(required, wrapped)
                for forbidden in exp.get('wrapped_must_not_contain', []):
                    self.assertNotIn(forbidden, wrapped)

                parsed = ac_bridge.parse_nexus_envelope(wrapped)
                self.assertIsNotNone(parsed)
                self.assertEqual(parsed['protocol'], 'AC-NEXUS/1')
                self.assertEqual(parsed['from'], exp['from'])
                self.assertEqual(parsed['to'], exp['to'])
                self.assertEqual(parsed['msg_id'], exp['msg_id'])
                self.assertEqual(parsed['kind'], exp['kind'])
                self.assertEqual(parsed['reply_to'], exp.get('reply_to'))
                self.assertEqual(parsed['body'], exp['body'])
                if 'sent_at' in exp:
                    self.assertEqual(parsed['sent_at'], exp['sent_at'])
                self.assertEqual(
                    parsed['reply_hint'],
                    f'[REPLY: ac-bridge.py send {exp["from"]} --reply-to {exp["msg_id"]} "<your reply>"]',
                )

    def test_reject_conformance_vectors(self):
        for vec in self.vectors['reject_vectors']:
            with self.subTest(vector=vec['id']):
                self.assertIsNone(ac_bridge.parse_nexus_envelope(vec['raw']))


class TestRunnableExamples(unittest.TestCase):
    def test_sessions_provider_example_emits_valid_json(self):
        script = os.path.join(ROOT, 'examples', 'sessions-provider.py')
        proc = subprocess.run(
            [sys.executable, '-B', script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIsInstance(data, list)
        self.assertGreaterEqual(len(data), 1)
        self.assertTrue(all('name' in item and 'status' in item for item in data))

    def test_deliver_cmd_handler_example_accepts_stdin_record(self):
        script = os.path.join(ROOT, 'examples', 'deliver-cmd-handler.py')
        sample = {
            'envelope': 'AC-NEXUS/1',
            'received_at': 1700000000000,
            'msg_id': 'm_example_0001',
            'from': 'vps-tokyo/worker',
            'to': 'my-mac/main',
            'kind': 'task',
            'reply_to': None,
            'body': 'Example task payload',
            'wrapped': '--- BEGIN NEXUS MESSAGE ---\nProtocol: AC-NEXUS/1\n--- BODY ---\nExample task payload\n--- END NEXUS MESSAGE ---',
            'meta': {},
        }
        env = dict(os.environ, NEXUS_PROTOCOL='AC-NEXUS/1', NEXUS_MSG_ID='m_example_0001')
        proc = subprocess.run(
            [sys.executable, '-B', script],
            input=json.dumps(sample),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('m_example_0001', proc.stdout)


if __name__ == '__main__':
    unittest.main()
