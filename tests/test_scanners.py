"""Contract tests for scanner normalization and secret-safe output."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from guardian.scanners import (
    _checkov_items,
    _clean_text,
    _gitleaks_items,
    _location,
    _osv_items,
    _semgrep_items,
)
from guardian.pipeline import plan_scan


class ScannerNormalizationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()

    def tearDown(self):
        self.temp.cleanup()

    def test_gitleaks_drops_secret_value_and_normalizes_path(self):
        finding, = _gitleaks_items([{
            "RuleID": "github-pat", "File": "src/app.py", "StartLine": 12,
            "Secret": "ghp_never_include_this_value",
        }], self.root)
        output = finding.to_dict()
        self.assertEqual(output["location"]["path"], "src/app.py")
        self.assertNotIn("ghp_never_include_this_value", str(output))
        self.assertEqual(output["category"], "secrets")

    def test_osv_parser_handles_severity_and_missing_optional_fields(self):
        findings = _osv_items({"results": [{
            "source": {"path": "requirements.txt"},
            "packages": [{"package": {"name": "demo", "version": "1.0"},
                          "vulnerabilities": [{"id": "GHSA-example", "severity": [{"score": "HIGH"}]}]}],
        }]}, self.root)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location.path, "requirements.txt")
        self.assertEqual(findings[0].severity, "high")

    def test_semgrep_uses_rule_severity_and_line(self):
        findings = _semgrep_items({"results": [{
            "check_id": "python.lang.security.audit.eval-detected",
            "path": "app.py", "start": {"line": 7}, "end": {"line": 7},
            "extra": {"severity": "ERROR", "metadata": {"confidence": "HIGH"},
                      "message": "Avoid eval"},
        }]}, self.root)
        self.assertEqual(findings[0].location.start_line, 7)
        self.assertEqual(findings[0].confidence, "high")

    def test_checkov_handles_malformed_line_range(self):
        findings = _checkov_items({"results": {"failed_checks": [{
            "check_id": "CKV_AWS_1", "check_name": "Example", "file_path": "main.tf",
            "file_line_range": "invalid", "severity": "HIGH",
        }]}}, self.root)
        self.assertIsNone(findings[0].location.start_line)

    def test_location_hides_paths_outside_repository(self):
        outside = self.root.parent / "outside.txt"
        self.assertEqual(_location(self.root, outside).path, "[outside-repository]")

    def test_common_secret_shapes_are_redacted(self):
        cleaned = _clean_text("token=abc123 ghp_" + "A" * 30)
        self.assertNotIn("abc123", cleaned)
        self.assertNotIn("ghp_" + "A" * 30, cleaned)

    def test_inventory_skips_installed_scanner_environment(self):
        (self.root / ".scanner-venv" / "Lib").mkdir(parents=True)
        (self.root / ".scanner-venv" / "Lib" / "large-package.py").write_text("ignored")
        (self.root / "app.py").write_text("safe")
        plan = plan_scan(self.root)
        self.assertIn(Path("app.py"), plan.files)
        self.assertFalse(any(".scanner-venv" in path.parts for path in plan.files))


if __name__ == "__main__":
    unittest.main()
