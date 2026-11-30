import json
from typing import Any, Dict
from urllib.parse import urlsplit

from langchain_core.tools import tool

from src.core.state import (
    AgentState,
    log_event,
    log_decision,
    log_error
)

from src.core import llm_client
from src.core.finding_parser import parse_scan_findings


# Maps vulnerability types to their CWE and OWASP classifications.
VULNERABILITIES = {
    "SQL Injection": {
        "cwe": "CWE-89",
        "owasp": "A03:2021 - Injection"
    },
    "XSS": {
        "cwe": "CWE-79",
        "owasp": "A03:2021 - Injection"
    },
    "File Upload": {
        "cwe": "CWE-434",
        "owasp": "Requires contextual review"
    }
}


# Normalizes URLs to maintain consistency when identifying duplicates.
def normalize_url(url):

    parsed = urlsplit(url)

    return (
        parsed.scheme.lower(),
        parsed.netloc.lower(),
        parsed.path or "/"
    )


# Separates structured findings from invalid, failed, or unstructured
# scanner reports that require manual review.
def validate_reports(reports):

    valid_reports = []
    review_reports = []

    for report in reports:

        if not isinstance(report, dict):

            review_reports.append({
                "report": report,
                "reason": "Invalid report format"
            })

            continue

        if report.get("success") is False:

            review_reports.append({
                "report": report,
                "reason": "Scanner execution failed"
            })

            continue

        required_fields = ("type", "url", "tool")

        if all(
            isinstance(report.get(field), str)
            and report[field].strip()
            for field in required_fields
        ):

            valid_reports.append(report.copy())

        else:

            review_reports.append({
                "report": report,
                "reason": (
                    "Unstructured report requires manual review"
                )
            })

    return valid_reports, review_reports


# Removes duplicate findings while preserving supporting evidence,
# scanner information, and vulnerability classifications.
def remove_duplicates(findings):

    unique = {}

    for finding in findings:

        if not isinstance(finding, dict):
            continue

        vuln_type = finding.get("type")
        url = finding.get("url")
        scanner = finding.get("tool")

        if not vuln_type or not url or not scanner:
            continue

        # Use a composite key so findings involving different
        # methods or parameters are not incorrectly combined.
        key = (
            vuln_type,
            normalize_url(url),
            str(finding.get("method") or "GET").upper(),
            str(finding.get("parameter") or "")
        )

        # Merge duplicate findings while retaining distinct
        # scanner names and supporting evidence.
        if key in unique:

            unique[key]["duplicate_count"] += 1

            if scanner not in unique[key]["tools"]:

                unique[key]["tools"].append(scanner)

            evidence = finding.get("evidence")

            if (
                evidence
                and evidence not in unique[key]["all_evidence"]
            ):

                unique[key]["all_evidence"].append(evidence)

            continue

        result = finding.copy()

        result["duplicate_count"] = 1
        result["tools"] = [scanner]
        result["all_evidence"] = []

        if finding.get("evidence"):

            result["all_evidence"].append(
                finding["evidence"]
            )

        classification = VULNERABILITIES.get(
            vuln_type,
            {
                "cwe": "Unknown",
                "owasp": "Requires review"
            }
        )

        result.update(classification)

        result["status"] = "Needs verification"

        result["severity"] = finding.get(
            "severity",
            "Unassessed"
        )

        result["exploitability"] = finding.get(
            "exploitability",
            "Unassessed"
        )

        result["assessment_status"] = "Pending review"

        unique[key] = result

    return list(unique.values())


@tool
def lookup_classification(vulnerability_type: str) -> dict:
    """Look up the CWE and OWASP classification of a finding."""

    return VULNERABILITIES.get(
        vulnerability_type,
        {
            "cwe": "Unknown",
            "owasp": "Requires review"
        }
    )


@tool
def review_evidence_quality(
    evidence_present: bool,
    independent_review: bool
) -> dict:
    """Determine whether a finding requires further human review."""

    if not evidence_present:

        return {
            "status": "Insufficient evidence",
            "review_required": True
        }

    if not independent_review:

        return {
            "status": "Needs verification",
            "review_required": True
        }

    return {
        "status": "Reviewed",
        "review_required": False
    }


# Prepares structured finding summaries and submits them to the
# shared LLM client for evidence quality review.
def review_with_llm(findings, state):

    system_prompt = llm_client.load_prompt(
        "triage_system.txt"
    )

    summaries = []

    for index, finding in enumerate(findings):

        summaries.append({
            "id": index,
            "type": finding.get("type"),
            "cwe": finding.get("cwe"),
            "owasp": finding.get("owasp"),
            "duplicate_count": finding.get(
                "duplicate_count", 1
            ),
            "evidence_present": bool(
                finding.get("all_evidence")
            ),
            "independent_review": False
        })

    return llm_client.call_llm_with_retry(
        system_prompt,
        json.dumps(summaries),
        "triage"
    )


# Main triage agent responsible for validating, deduplicating,
# classifying, and reviewing findings received from the scanner.
def triage_agent(state: AgentState) -> Dict[str, Any]:

    updates = {}
    current_state = dict(state)

    # Maintain a local working state while returning only modified
    # fields to avoid overwriting unrelated agent state.
    def record(change):

        updates.update(change)
        current_state.update(change)

    record(
        log_event(
            current_state,
            "triage",
            "Triage agent started"
        )
    )
    # Print triage start to the terminal
    print("[TRIAGE] Starting triage agent")

    if current_state.get("status") == "failed":

        return updates

    raw_findings = current_state.get("scan_findings", [])

    # Print number of raw findings to the terminal
    print(f"[TRIAGE] Received {len(raw_findings)} raw scanner reports")

    if not raw_findings:

        record(
            log_decision(
                current_state,
                "triage",
                "No findings to review"
            )
        )

        record({"vulnerabilities": []})

        return updates

    # Convert raw scanner output into structured findings that the rest
    # of the pipeline expects (type, url, severity, file_path, etc.).
    target_url = current_state.get("target_url", "http://127.0.0.1:3000")
    structured_findings = parse_scan_findings(raw_findings, target_url)

    record(
        log_decision(
            current_state,
            "triage",
            f"Parsed {len(raw_findings)} raw reports into {len(structured_findings)} structured findings"
        )
    )
    # Print parsed findings count to the terminal
    print(f"[TRIAGE] Parsed into {len(structured_findings)} structured findings")

    valid_reports, review_reports = validate_reports(
        structured_findings
    )

    vulnerabilities = remove_duplicates(valid_reports)

    # Assign stable IDs so the remediator can track each finding
    for i, v in enumerate(vulnerabilities):
        v["id"] = f"VULN-{i:03d}"

    record(
        log_decision(
            current_state,
            "triage",
            f"{len(review_reports)} reports require manual review"
        )
    )

    record(
        log_decision(
            current_state,
            "triage",
            f"Processed into {len(vulnerabilities)} unique findings"
        )
    )
    # Print unique vulnerabilities count to the terminal
    print(f"[TRIAGE] After validation + dedupe: {len(vulnerabilities)} unique vulnerabilities")

    try:

        if vulnerabilities:
            # Print LLM review start to the terminal
            print("[TRIAGE] Sending findings to LLM for evidence review...")

            result = review_with_llm(
                vulnerabilities,
                current_state
            )

            # Match LLM reviews to their corresponding findings
            # and validate identifiers before accessing the list.
            for review in result.get("reviews", []):

                index = review.get("id")

                if (
                    type(index) is int
                    and 0 <= index < len(vulnerabilities)
                ):

                    reasoning = str(
                        review.get("reasoning", "")
                    )

                    vulnerabilities[index][
                        "reasoning"
                    ] = reasoning

                    vulnerabilities[index][
                        "review_required"
                    ] = True

                    record(
                        log_decision(
                            current_state,
                            "triage",
                            reasoning
                        )
                    )

    # Preserve existing findings if the LLM review fails.
    except Exception as error:

        record(
            log_error(
                current_state,
                "triage",
                str(error)
            )
        )

    record({"vulnerabilities": vulnerabilities})

    record(
        log_event(
            current_state,
            "triage",
            "Triage agent finished"
        )
    )
    # Print triage finish summary to the terminal
    print(f"[TRIAGE] Finished. {len(vulnerabilities)} vulnerabilities ready for remediation")

    return updates
