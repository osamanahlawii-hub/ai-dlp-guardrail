"""Unit tests for AI DLP Guardrail (using 100% synthetic test values)."""

import json
import tempfile
import unittest
from pathlib import Path

from guardrail import append_audit_log, export_markdown_report, redact_text


class TestRedactor(unittest.TestCase):
    def test_clean_text_has_no_findings(self):
        text = "Please explain the difference between RTO and RPO in plain English."
        result = redact_text(text)
        self.assertTrue(result.is_clean)
        self.assertEqual(result.risk_score, 0)
        self.assertEqual(result.risk_level, "CLEAN")
        self.assertEqual(result.redacted_text, text)

    def test_emirates_id_and_uae_phone_redacted(self):
        text = "Contact 050 555 0192 with EID 784-1999-7654321-3."
        result = redact_text(text)
        self.assertIn("[REDACTED_EMIRATES_ID]", result.redacted_text)
        self.assertIn("[REDACTED_PHONE]", result.redacted_text)
        self.assertNotIn("784-1999-7654321-3", result.redacted_text)
        self.assertNotIn("050 555 0192", result.redacted_text)

    def test_uae_iban_and_email_redacted(self):
        text = "Send receipt to user@example.com for AE070331234567890123456."
        result = redact_text(text)
        self.assertIn("[REDACTED_EMAIL]", result.redacted_text)
        self.assertIn("[REDACTED_IBAN]", result.redacted_text)

    def test_secret_assignment_and_bearer_token(self):
        text = "API_KEY=demo_placeholder_key_123456 and Bearer abcdef1234567890"
        result = redact_text(text)
        self.assertIn("[REDACTED_SECRET]", result.redacted_text)
        self.assertIn("[REDACTED_TOKEN]", result.redacted_text)
        self.assertNotIn("demo_placeholder_key_123456", result.redacted_text)

    def test_luhn_filters_invalid_number_and_catches_valid_test_card(self):
        # 4111-1111-1111-1111 is a standard public Luhn-valid test number.
        valid = redact_text("Card: 4111 1111 1111 1111")
        invalid = redact_text("Order ID: 4111 1111 1111 1112")
        self.assertIn("[REDACTED_CARD]", valid.redacted_text)
        self.assertNotIn("[REDACTED_CARD]", invalid.redacted_text)

    def test_internal_ip_and_classification_flag(self):
        text = "STRICTLY CONFIDENTIAL: host 192.168.1.50"
        result = redact_text(text)
        self.assertIn("[CLASSIFICATION_FLAG]", result.redacted_text)
        self.assertIn("[REDACTED_INTERNAL_IP]", result.redacted_text)

    def test_mask_mode_hides_middle_characters(self):
        text = "Email: person@example.com"
        result = redact_text(text, mode="mask")
        self.assertNotIn("person@example.com", result.redacted_text)
        self.assertIn("p***@example.com", result.redacted_text)

    def test_audit_log_and_report_never_store_raw_pii(self):
        secret_eid = "784-1995-9999999-7"
        result = redact_text(f"Employee ID: {secret_eid}")
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "audit.json"
            report_file = Path(tmp) / "report.md"
            append_audit_log(result, log_path=log_file, source="unit-test")
            export_markdown_report(result, report_path=report_file, source="unit-test")

            log_raw = log_file.read_text(encoding="utf-8")
            report_raw = report_file.read_text(encoding="utf-8")
            self.assertNotIn(secret_eid, log_raw)
            self.assertNotIn(secret_eid, report_raw)
            parsed = json.loads(log_raw)
            self.assertEqual(len(parsed), 1)
            self.assertEqual(parsed[0]["action"], "REDACTED")


if __name__ == "__main__":
    unittest.main()
