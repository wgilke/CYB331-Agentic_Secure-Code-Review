import unittest
from unittest.mock import patch
from copy import deepcopy

from src.agents.triage import (
    triage_agent,
    review_with_llm,
    remove_duplicates,
    validate_reports
)


class TestTriage(unittest.TestCase):

    def test_empty_findings(self):

        state = {
            "status": "scan_complete",
            "scan_findings": []
        }

        result = triage_agent(state)

        self.assertEqual(result["vulnerabilities"], [])


    def test_partial_state_updates(self):

        state = {
            "session_id": "test-session",
            "status": "scan_complete",
            "scan_findings": []
        }

        result = triage_agent(state)

        self.assertNotIn("session_id", result)
        self.assertNotIn("scan_findings", result)


    def test_original_state_unchanged(self):

        state = {
            "status": "scan_complete",
            "scan_findings": [],
            "logs": [],
            "decisions": [],
            "errors": []
        }

        original_state = deepcopy(state)

        triage_agent(state)

        self.assertEqual(state, original_state)


    def test_failed_scanner(self):

        state = {
            "status": "failed",
            "scan_findings": []
        }

        result = triage_agent(state)

        self.assertNotIn("vulnerabilities", result)


    @patch("src.agents.triage.llm_client.call_llm_with_retry")
    @patch("src.agents.triage.llm_client.load_prompt")
    def test_llm_integration(self, mock_prompt, mock_llm):

        mock_prompt.return_value = "Test system prompt"
        mock_llm.return_value = {"reviews": []}

        result = review_with_llm([], {})

        self.assertEqual(result, {"reviews": []})

        mock_prompt.assert_called_once_with(
            "triage_system.txt"
        )

        mock_llm.assert_called_once_with(
            "Test system prompt",
            "[]",
            "triage"
        )


    def test_duplicate_findings(self):

        findings = [
            {
                "type": "XSS",
                "url": "http://example.test/sample",
                "tool": "mock_scanner",
                "evidence": "Synthetic test finding"
            },
            {
                "type": "XSS",
                "url": "http://example.test/sample",
                "tool": "mock_scanner",
                "evidence": "Synthetic test finding"
            }
        ]

        result = remove_duplicates(findings)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["duplicate_count"], 2)
        self.assertEqual(result[0]["cwe"], "CWE-79")
        self.assertEqual(
            result[0]["status"],
            "Needs verification"
        )


    def test_unstructured_report(self):

        reports = [{
            "tool": "mock_scanner",
            "endpoint": "/sample",
            "success": True,
            "stdout": "Synthetic report"
        }]

        valid, review = validate_reports(reports)

        self.assertEqual(len(valid), 0)
        self.assertEqual(len(review), 1)


    def test_failed_report(self):

        reports = [{
            "tool": "mock_scanner",
            "success": False,
            "error": "Synthetic execution failure"
        }]

        valid, review = validate_reports(reports)

        self.assertEqual(len(valid), 0)
        self.assertEqual(len(review), 1)


    def test_invalid_report(self):

        reports = [
            None,
            "Invalid report",
            123
        ]

        valid, review = validate_reports(reports)

        self.assertEqual(len(valid), 0)
        self.assertEqual(len(review), 3)


if __name__ == "__main__":
    unittest.main()