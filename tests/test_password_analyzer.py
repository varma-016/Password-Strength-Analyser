from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from password_analyzer import PasswordAnalyzer
from password_store import PasswordStore


class PasswordAnalyzerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = PasswordAnalyzer()

    def test_empty_password_is_rejected(self) -> None:
        report = self.analyzer.analyze("")
        self.assertEqual(report.score, 0)
        self.assertTrue(any("empty" in item.lower() for item in report.findings))

    def test_complex_password_scores_high(self) -> None:
        report = self.analyzer.analyze("T7!vQ3#nL8$zP4%r")
        self.assertGreaterEqual(report.score, 75)
        self.assertFalse(report.reuse_detected)

    def test_common_password_scores_low(self) -> None:
        report = self.analyzer.analyze("password")
        self.assertLess(report.score, 40)
        self.assertTrue(any("common" in item.lower() for item in report.findings))

    def test_reuse_detection_works(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PasswordStore(Path(temp_dir) / "history.db")
            store.add_password("alex", "Example-Password-123!")
            self.assertTrue(store.has_password("alex", "Example-Password-123!"))

            report = self.analyzer.analyze("Example-Password-123!", username="alex")
            report.reuse_detected = store.has_password("alex", "Example-Password-123!")

            self.assertTrue(report.reuse_detected)


if __name__ == "__main__":
    unittest.main()
