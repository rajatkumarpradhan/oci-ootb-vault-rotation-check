import os
import unittest

from vrc_check import model, rules

EX = os.path.join(os.path.dirname(__file__), "..", "examples")


class TestMessy(unittest.TestCase):
    def setUp(self):
        doc = model.load(os.path.join(EX, "secrets_messy.json"))
        self.findings = rules.run_all(doc)

    def test_active_without_rotation_is_critical(self):
        f = [x for x in self.findings if x.rule == "VRC001"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, "CRITICAL")
        self.assertIn("db-admin-password", f[0].message)

    def test_interval_over_policy_is_high(self):
        f = [x for x in self.findings if x.rule == "VRC002"]
        self.assertEqual(len(f), 1)
        self.assertIn("api-signing-key", f[0].message)

    def test_overdue_rotation_is_high(self):
        f = [x for x in self.findings if x.rule == "VRC003"]
        self.assertEqual(len(f), 1)
        self.assertIn("payments-webhook-secret", f[0].message)

    def test_missing_alarm_flagged_once(self):
        f = [x for x in self.findings if x.rule == "VRC004"]
        self.assertEqual(len(f), 1)
        self.assertIn("3 rotating secret", f[0].message)

    def test_pending_deletion_skipped(self):
        self.assertFalse(any("old-sandbox-key" in f.message
                             for f in self.findings))

    def test_healthy_secret_not_flagged_for_rotation(self):
        self.assertFalse(any("ci-deploy-token" in f.message
                             and f.rule in ("VRC001", "VRC002", "VRC003")
                             for f in self.findings))

    def test_sorted_critical_first(self):
        ranks = [rules.RANK[f.severity] for f in self.findings]
        self.assertEqual(ranks, sorted(ranks))

    def test_total_count(self):
        self.assertEqual(len(self.findings), 4)


class TestBoundaries(unittest.TestCase):
    def _doc(self, interval, last_rotated, alarm=True):
        return {"rotation_alarm": alarm,
                "secrets": [{"id": "s", "name": "s", "state": "ACTIVE",
                             "rotation": {"enabled": True,
                                          "interval_days": interval},
                             "last_rotated_days": last_rotated}]}

    def test_policy_boundary_clean(self):
        self.assertEqual(rules.run_all(self._doc(90, 90)), [])

    def test_one_day_overdue_flagged(self):
        f = rules.run_all(self._doc(30, 31))
        self.assertEqual([x.rule for x in f], ["VRC003"])


class TestClean(unittest.TestCase):
    def test_clean_export_has_no_findings(self):
        doc = model.load(os.path.join(EX, "secrets_clean.json"))
        self.assertEqual(rules.run_all(doc), [])


if __name__ == "__main__":
    unittest.main()
