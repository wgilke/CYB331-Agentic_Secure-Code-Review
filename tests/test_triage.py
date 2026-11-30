import unittest
from unittest.mock import patch
from copy import deepcopy

from src.agents.triage import (
    triage_agent,
    review_with_llm,
    remove_duplicates
)


class TestTriage(unittest.TestCase):

    def test_empty_findings(self):

        state = {
            "status": "running",
            "scan_findings": [],
            "logs": [],
            "decisions": [],
            "errors": []
        }

        result = triage_agent(state)

        self.assertEqual(result["vulnerabilities"], [])

    def test_partial_state_updates(self):

        state = {
            "session_id": "test-session",
            "status": "running",
            "scan_findings": [],
            "logs": [],
            "decisions": [],
            "errors": []
        }

        result = triage_agent(state)

        self.assertNotIn("session_id", result)
        self.assertNotIn("scan_findings", result)

    def test_original_state_unchanged(self):

        state = {
            "status": "running",
            "scan_findings": [],
            "logs": [],
            "decisions": [],
            "errors": []
        }

        original = deepcopy(state)

        triage_agent(state)

        self.assertEqual(state, original)

    def test_failed_scanner(self):

        state = {
            "status": "failed",
            "logs": []
        }

        result = triage_agent(state)

        self.assertNotIn("vulnerabilities", result)

    @patch("src.agents.triage.llm_client.call_llm_with_retry")
    @patch("src.agents.triage.llm_client.load_prompt")
    def test_llm_integration(self, mock_prompt, mock_llm):

        mock_prompt.return_value = "Test system prompt"

        mock_llm.return_value = {
            "reviews": []
        }

        result = review_with_llm([], {})

        mock_prompt.assert_called_once_with(
            "triage_system.txt"
        )

        mock_llm.assert_called_once()

        self.assertEqual(result, {"reviews": []})

    def test_duplicate_findings(self):

        finding = {
            "type": "XSS",
            "tool": "mock_scanner",
            "url": "http://example.test/sample",
            "evidence": "Synthetic test finding"
        }

        findings = [
            finding.copy(),
            finding.copy()
        ]

        result = remove_duplicates(findings)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["duplicate_count"], 2)
        self.assertEqual(result[0]["cwe"], "CWE-79")
        self.assertEqual(
            result[0]["status"],
            "Needs verification"
        )


if __name__ == "__main__":
    unittest.main()