"""
Unit tests for the audit-log integrity: HMAC key outside the code (file, 0600) and the hash chain.
Run from the acl_policy root:  python3 -m unittest discover -s tests -v
"""
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import tamper_logger as tl  # noqa: E402


class AuditChain(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="audit-")
        self.key = os.path.join(self.dir, "keys", "hmac.key")
        self.log = os.path.join(self.dir, "logs", "audit.json")

    def logger(self):
        with redirect_stdout(io.StringIO()):
            return tl.TamperLogger(log_file=self.log, key_file=self.key)

    def write(self, logger, n):
        with redirect_stdout(io.StringIO()):
            for i in range(n):
                logger.log("netconf", "edit-config", f"record {i}", severity="info")

    def lines(self):
        with open(self.log) as f:
            return [l for l in f.read().splitlines() if l.strip()]

    def save(self, lines):
        with open(self.log, "w") as f:
            f.write("\n".join(lines) + "\n")

    def verify(self):
        return tl.verify_chain(self.log, tl.load_or_create_key(self.key))

    # --- key handling ---------------------------------------------------------------------
    def test_key_created_with_mode_600(self):
        self.logger()
        self.assertEqual(stat.S_IMODE(os.stat(self.key).st_mode), 0o600)
        with open(self.key, "rb") as f:
            self.assertGreaterEqual(len(f.read()), 32)

    def test_group_readable_key_refused(self):
        self.logger()
        os.chmod(self.key, 0o640)
        with self.assertRaises(PermissionError):
            self.logger()

    def test_short_key_refused(self):
        os.makedirs(os.path.dirname(self.key))
        fd = os.open(self.key, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(fd, b"short")
        os.close(fd)
        with self.assertRaises(ValueError):
            self.logger()

    def test_no_key_in_source(self):
        with open(os.path.join(ROOT, "tamper_logger.py")) as f:
            self.assertNotIn("tamper_detection_key_change_in_production", f.read())

    # --- chain ----------------------------------------------------------------------------
    def test_intact_chain_verifies(self):
        self.write(self.logger(), 20)
        r = self.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["verified"], 21)                  # chain_start + 20
        self.assertEqual(r["head"]["seq"], 20)

    def test_modified_record_detected(self):
        self.write(self.logger(), 10)
        lines = self.lines()
        e = json.loads(lines[5]); e["details"] = "harmless"
        lines[5] = json.dumps(e)
        self.save(lines)
        self.assertFalse(self.verify()["ok"])

    def test_deleted_record_detected(self):
        self.write(self.logger(), 10)
        lines = self.lines()
        del lines[4]
        self.save(lines)
        r = self.verify()
        self.assertFalse(r["ok"])
        self.assertIn("follows", r["first_error"]["reason"])

    def test_reordered_records_detected(self):
        self.write(self.logger(), 10)
        lines = self.lines()
        lines[3], lines[4] = lines[4], lines[3]
        self.save(lines)
        self.assertFalse(self.verify()["ok"])

    def test_forged_record_with_other_key_detected(self):
        self.write(self.logger(), 5)
        lines = self.lines()
        last = json.loads(lines[-1])
        forged = dict(last, seq=last["seq"] + 1, prev_signature=last["integrity_signature"], details="forged")
        forged["integrity_signature"] = tl.sign_entry(b"x" * 32, forged)
        self.save(lines + [json.dumps(forged)])
        self.assertFalse(self.verify()["ok"])

    def test_resigned_record_without_chain_fix_detected(self):
        """Even with the key, changing one record breaks the next record's prev_signature."""
        self.write(self.logger(), 6)
        key = tl.load_or_create_key(self.key)
        lines = self.lines()
        e = json.loads(lines[2]); e["details"] = "rewritten"; e["integrity_signature"] = tl.sign_entry(key, e)
        lines[2] = json.dumps(e)
        self.save(lines)
        r = self.verify()
        self.assertFalse(r["ok"])
        self.assertIn("prev_signature", r["first_error"]["reason"])

    def test_chain_continues_after_restart(self):
        self.write(self.logger(), 5)
        self.write(self.logger(), 5)                         # new instance = service restart
        r = self.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["chains"], 1)
        self.assertEqual(r["head"]["seq"], 10)

    def test_broken_tail_at_restart_starts_new_chain_and_is_flagged(self):
        self.write(self.logger(), 5)
        lines = self.lines()
        e = json.loads(lines[-1]); e["details"] = "edited while stopped"
        lines[-1] = json.dumps(e)
        self.save(lines)
        lg = self.logger()
        start = list(lg.logs)[-1]
        self.assertEqual(start["action"], "chain_start")
        self.assertEqual(start["severity"], "critical")

    def test_legacy_records_before_chain_are_tolerated(self):
        os.makedirs(os.path.dirname(self.log))
        self.save([json.dumps({"timestamp": "t", "event_type": "x", "action": "old", "details": "legacy"})])
        self.write(self.logger(), 3)
        r = self.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["legacy"], 1)

    def test_file_queries_are_bounded(self):
        self.write(self.logger(), 30)
        lg = self.logger()
        self.assertEqual(len(lg._read_from_file(limit=10)), 10)


if __name__ == "__main__":
    unittest.main()
