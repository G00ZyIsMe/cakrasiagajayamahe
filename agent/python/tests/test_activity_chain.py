import os
import tempfile
import unittest

import dlp_agent
from cakra_integrity import verify_activity_chain


class ActivityHashChainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-chain-")
        self.db = os.path.join(self.tmp, "activity.db")
        self.conn = dlp_agent.init_db(self.db)

    def tearDown(self):
        self.conn.close()

    def test_init_db_adds_chain_columns(self):
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(activity_log)")}
        self.assertIn("prev_hash", cols)
        self.assertIn("row_hash", cols)

    def test_write_log_builds_verifiable_chain(self):
        dlp_agent.write_log(self.conn, "alice", "/x/a.txt", "Rahasia", ["nik"],
                            "usb", "report", detail="one", risk_score=80, incident=True,
                            incident_id="INC-1", content_hash="aa")
        dlp_agent.write_log(self.conn, "alice", "/x/b.txt", "Rahasia", ["npwp"],
                            "print", "report", detail="two", risk_score=81, incident=True,
                            incident_id="INC-2", content_hash="bb")
        rows = self.conn.execute(
            "SELECT prev_hash,row_hash FROM activity_log ORDER BY id").fetchall()
        self.assertEqual(rows[0][0], "")
        self.assertNotEqual(rows[0][1], "")
        self.assertEqual(rows[1][0], rows[0][1])
        ok, detail = verify_activity_chain(self.conn)
        self.assertTrue(ok, detail)
        self.assertEqual(detail["checked"], 2)

    def test_tamper_breaks_verification(self):
        dlp_agent.write_log(self.conn, "alice", "/x/a.txt", "Rahasia", ["nik"],
                            "usb", "report", detail="one")
        dlp_agent.write_log(self.conn, "alice", "/x/b.txt", "Rahasia", ["nik"],
                            "usb", "report", detail="two")
        self.conn.execute("UPDATE activity_log SET detail='changed' WHERE id=1")
        ok, detail = verify_activity_chain(self.conn)
        self.assertFalse(ok)
        self.assertEqual(detail["state"], "hash_mismatch")

    def test_chain_disabled_still_inserts_legacy_rows(self):
        dlp_agent.write_log(self.conn, "alice", "/x/a.txt", "Rahasia", ["nik"],
                            "usb", "report", detail="one", hash_chain=False)
        row = self.conn.execute(
            "SELECT prev_hash,row_hash FROM activity_log WHERE id=1").fetchone()
        self.assertEqual(row, ("", ""))
        ok, detail = verify_activity_chain(self.conn)
        self.assertTrue(ok)
        self.assertEqual(detail["state"], "no_hashed_rows")
        self.assertEqual(detail["legacy"], 1)


if __name__ == "__main__":
    unittest.main()
