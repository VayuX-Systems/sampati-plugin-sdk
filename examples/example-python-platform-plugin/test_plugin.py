import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).parent


class TestExamplePythonPlugin(unittest.TestCase):
    def invoke(self, payload):
        proc = subprocess.run(
            [sys.executable, str(HERE / "plugin.py")],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            check=True,
        )
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def test_manifest(self):
        resp = self.invoke({"protocol_version": "1.0.0", "method": "manifest"})
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["result"]["id"], "example.python_demo")

    def test_health_check_and_collect(self):
        ctx = {"instance_id": "i1", "org_id": "o1", "entity_id": "e1", "config": {}, "secrets": {"api_token": "tok-123"}}
        hc = self.invoke({"protocol_version": "1.0.0", "method": "health_check", "context": ctx})
        self.assertTrue(hc["ok"])
        self.assertTrue(hc["result"]["ok"])

        col = self.invoke({"protocol_version": "1.0.0", "method": "collect", "context": ctx})
        self.assertTrue(col["ok"])
        self.assertEqual(col["result"]["status"], "complete")
        rec = col["result"]["records"][0]
        self.assertEqual(len(rec["content_hash"]), 64)
        self.assertNotIn("tok-123", json.dumps(rec))


if __name__ == "__main__":
    unittest.main()
