import os
import tempfile
import unittest

from vrc_check import model

EX = os.path.join(os.path.dirname(__file__), "..", "examples")


class TestLoad(unittest.TestCase):
    def _write(self, text):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_load_ok(self):
        doc = model.load(os.path.join(EX, "secrets_messy.json"))
        self.assertEqual(len(doc["secrets"]), 5)

    def test_rejects_bad_json(self):
        with self.assertRaises(model.LoadError):
            model.load(self._write("{nope"))

    def test_rejects_missing_file(self):
        with self.assertRaises(model.LoadError):
            model.load("/no/such/file.json")

    def test_rejects_missing_section(self):
        with self.assertRaises(model.LoadError):
            model.load(self._write('{"other": []}'))

    def test_rejects_unknown_state(self):
        bad = self._write(
            '{"secrets": [{"id": "s", "name": "s", "state": "GONE",'
            ' "rotation": {"enabled": true, "interval_days": 30},'
            ' "last_rotated_days": 1}]}')
        with self.assertRaises(model.LoadError):
            model.load(bad)

    def test_rejects_bad_interval(self):
        bad = self._write(
            '{"secrets": [{"id": "s", "name": "s", "state": "ACTIVE",'
            ' "rotation": {"enabled": true, "interval_days": 0},'
            ' "last_rotated_days": 1}]}')
        with self.assertRaises(model.LoadError):
            model.load(bad)


if __name__ == "__main__":
    unittest.main()
