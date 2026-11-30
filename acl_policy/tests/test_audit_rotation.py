"""
Unit tests for audit-log rotation and the fail-closed audit trail (tamper_logger.py).
  * rotation: the file is renamed at the size limit, the hash chain continues in the new file, `verify`
    checks rotated files + current file as one chain, and a restart after a rotation resumes the chain;
  * fail-closed: a failed write does not advance the chain, available() is False until a write succeeds,
    and the recovery record states how many records were lost; the chain stays verifiable without gaps.
Run from the acl_policy root:  python3 -m unittest discover -s tests -v
"""
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import tamper_logger as tl  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="audit-rot-")
        self.log = os.path.join(self.dir, "logs", "tamper_logs.json")
        self.key = os.path.join(self.dir, "keys", "hmac.key")
        self.out = io.StringIO()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def logger(self, **kw):
        with redirect_stdout(self.out):
            return tl.TamperLogger(log_file=self.log, key_file=self.key, **kw)

    def write(self, lg, n, tag="evt"):
        with redirect_stdout(self.out):
            for i in range(n):
                lg.log("netconf", "get", f"{tag} {i}", severity="info", is_tampering=False)

    def files(self):
        return tl.rotated_files(self.log) + [self.log]

    def seqs(self):
        out = []
        for p in self.files():
            with open(p) as f:
                out += [json.loads(l)["seq"] for l in f if l.strip()]
        return out


class Rotation(Base):
    def test_rotates_and_chain_spans_files(self):
        lg = self.logger(max_bytes=4000)
        self.write(lg, 40)
        rotated = tl.rotated_files(self.log)
        self.assertGreaterEqual(len(rotated), 2)
        for p in rotated:
            self.assertLessEqual(os.path.getsize(p), 4000)
        seqs = self.seqs()
        self.assertEqual(seqs, list(range(len(seqs))))          # one chain, no gap across files
        rep = lg.verify_file()
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["verified"], len(seqs))
        # the current file alone does not start at seq 0: verified only together with its predecessors
        self.assertFalse(tl.verify_chain(self.log, lg._key)["ok"])

    def test_restart_after_rotation_resumes_chain(self):
        lg = self.logger(max_bytes=4000)
        self.write(lg, 25)
        with open(self.log, "w"):
            pass                                                # e.g. crash right after a rotation
        lg2 = self.logger(max_bytes=4000)
        self.write(lg2, 3, "after")
        seqs = self.seqs()
        self.assertEqual(seqs, list(range(len(seqs))))
        self.assertTrue(lg2.verify_file()["ok"])

    def test_archived_copies_are_not_part_of_the_chain(self):
        lg = self.logger(max_bytes=0)
        self.write(lg, 3)
        shutil.copy(self.log, self.log + ".20261115-120000-e2e-archived")
        self.assertEqual(tl.rotated_files(self.log), [])

    def test_no_rotation_when_disabled(self):
        lg = self.logger(max_bytes=0)
        self.write(lg, 30)
        self.assertEqual(tl.rotated_files(self.log), [])
        self.assertTrue(lg.verify_file()["ok"])


class FailClosed(Base):
    def break_log(self):
        os.rename(self.log, self.log + ".moved")
        os.mkdir(self.log)                                      # open(..., "a") now fails

    def repair_log(self):
        os.rmdir(self.log)
        os.rename(self.log + ".moved", self.log)

    def test_failed_write_blocks_until_recovered(self):
        lg = self.logger(max_bytes=0)
        self.write(lg, 5)
        head = lg._seq
        self.assertTrue(lg.available())
        self.break_log()
        self.write(lg, 3, "lost")
        self.assertFalse(lg.write_ok)
        self.assertEqual(lg._seq, head)                         # chain not advanced by unwritten records
        with redirect_stdout(self.out):
            self.assertFalse(lg.available())                    # retry fails while the log is broken
        self.repair_log()
        with redirect_stdout(self.out):
            self.assertTrue(lg.available())
        self.write(lg, 2, "after")
        with open(self.log) as f:
            recs = [json.loads(l) for l in f if l.strip()]
        note = [r for r in recs if r["action"] == "write_recovered"]
        self.assertEqual(len(note), 1)
        self.assertIn("3 audit record(s) could not be written", note[0]["details"])
        self.assertEqual([r["seq"] for r in recs], list(range(len(recs))))
        self.assertTrue(lg.verify_file()["ok"])

    def test_recovery_note_written_before_next_record(self):
        lg = self.logger(max_bytes=0)
        self.write(lg, 2)
        self.break_log()
        self.write(lg, 1, "lost")
        self.repair_log()
        self.write(lg, 1, "next")                               # log() itself retries first
        with open(self.log) as f:
            actions = [json.loads(l)["action"] for l in f if l.strip()]
        self.assertEqual(actions[-2:], ["write_recovered", "get"])
        self.assertTrue(lg.write_ok)


if __name__ == "__main__":
    unittest.main()
