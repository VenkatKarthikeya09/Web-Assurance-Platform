from pathlib import Path
import tempfile
import unittest
from src.fusion_engine import run_fusion


class TestFusion(unittest.TestCase):
    def test_zap_and_semgrep_sql_findings_merge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            s = run_fusion(Path(td))
            self.assertEqual(s["raw_count"], 5)
            self.assertEqual(s["fused_count"], 4)
            sql_finding = [f for f in s["findings"] if f["category"] == "sql"][0]
            self.assertEqual(sql_finding["corroborated_by"], ["OWASP-ZAP", "Semgrep"])


if __name__ == "__main__":
    unittest.main()
