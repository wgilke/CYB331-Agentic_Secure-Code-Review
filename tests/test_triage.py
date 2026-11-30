import unittest
from unittest.mock import patch
from copy import deepcopy

from src.agents.triage import (
    triage_agent,
    review_with_llm,
    remove_duplicates,
    validate_reports
)


# Tests triage functionality using synthetic scanner reports
# and mocked LLM responses without running external scanners.
class TestTriage(unittest.TestCase):

    # Tests handling of empty scanner findings.
    def test_empty_findings(self):

        state = {
            "status": "scan_complete",
            "scan_findings": []
        }

        result = triage_agent(state)

        self.assertEqual(result["vulnerabilities"], [])


    # Ensures the agent returns only modified state fields.
    def test_partial_state_updates(self):

        state = {
            "session_id": "test-session",
            "status": "scan_complete",
            "scan_findings": []
        }

        result = triage_agent(state)

        self.assertNotIn("session_id", result)
        self.assertNotIn("scan_findings", result)


    # Ensures the original state remains unchanged.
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


    # Tests behavior when the scanner fails.
    def test_failed_scanner(self):

        state = {
            "status": "failed",
            "scan_findings": []
        }

        result = triage_agent(state)

        self.assertNotIn("vulnerabilities", result)


    # Verifies integration with the shared LLM client and prompt loader.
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


    # Tests duplicate detection and vulnerability classification.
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


    # Ensures unstructured reports are flagged for manual review.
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


    # Tests validation of failed scanner reports.
    def test_failed_report(self):

        reports = [{
            "tool": "mock_scanner",
            "success": False,
            "error": "Synthetic execution failure"
        }]

        valid, review = validate_reports(reports)

        self.assertEqual(len(valid), 0)
        self.assertEqual(len(review), 1)


    # Tests handling of invalid report formats.
    def test_invalid_report(self):

        reports = [
            None,
            "Invalid report",
            123
        ]

        valid, review = validate_reports(reports)

        self.assertEqual(len(valid), 0)
        self.assertEqual(len(review), 3)


    # Tests full triage processing using synthetic raw scanner metadata.
    def test_raw_scanner_integration(self):

        state = {
            "status": "scan_complete",
            "scan_findings": [{
                "tool": "mock_scanner",
                "endpoint": "/sample",
                "success": True,
                "stdout": "Synthetic report",
                "stderr": "",
                "returncode": 0,
                "iteration": 1
            }]
        }

        original = deepcopy(state)

        result = triage_agent(state)

        self.assertEqual(result["vulnerabilities"], [])

        # Verify that the raw report was flagged for manual review
        # rather than incorrectly classified as a vulnerability.
        self.assertTrue(
            any(
                "1 reports require manual review"
                in str(decision)
                for decision in result.get("decisions", [])
            )
        )

        self.assertEqual(state, original)
        self.assertNotIn("scan_findings", result)


    # Tests full triage processing using a synthetic structured finding.
    def test_structured_finding_integration(self):

        state = {
            "status": "scan_complete",
            "scan_findings": [{
                "type": "XSS",
                "tool": "mock_scanner",
                "url": "http://example.test/sample",
                "endpoint": "/sample",
                "evidence": "Synthetic finding"
            }]
        }

        with patch(
            "src.agents.triage.review_with_llm",
            return_value={"reviews": []}
        ):
            result = triage_agent(state)

        self.assertEqual(len(result["vulnerabilities"]), 1)

        finding = result["vulnerabilities"][0]

        self.assertEqual(finding["cwe"], "CWE-79")
        self.assertEqual(finding["severity"], "Unassessed")
        self.assertEqual(finding["status"], "Needs verification")
        self.assertEqual(finding["endpoint"], "/sample")


if __name__ == "__main__":
    unittest.main()