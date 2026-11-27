
import json
from typing import Any, Dict
from urllib.parse import urlsplit

from langchain_core.messages import (
    SystemMessage,
    HumanMessage,
    ToolMessage
)
from langchain_core.tools import tool

from src.core.state import (
    AgentState,
    log_event,
    log_decision,
    log_error
)

from src.core.llm_client import get_llm_model


# Vulnerability classifications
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


def normalize_url(url):
    parsed = urlsplit(url)

    return (
        parsed.scheme.lower(),
        parsed.netloc.lower(),
        parsed.path or "/"
    )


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

        key = (
            vuln_type,
            normalize_url(url),
            finding.get("method", "GET").upper(),
            finding.get("parameter", "")
        )

        if key in unique:
            unique[key]["duplicate_count"] += 1

            if scanner not in unique[key]["tools"]:
                unique[key]["tools"].append(scanner)

            evidence = finding.get("evidence")

            if evidence and evidence not in unique[key]["all_evidence"]:
                unique[key]["all_evidence"].append(evidence)

            continue

        result = finding.copy()

        result["duplicate_count"] = 1
        result["tools"] = [scanner]
        result["all_evidence"] = []

        if finding.get("evidence"):
            result["all_evidence"].append(finding["evidence"])

        classification = VULNERABILITIES.get(
            vuln_type,
            {
                "cwe": "Unknown",
                "owasp": "Requires review"
            }
        )

        result.update(classification)

        result["status"] = "Needs verification"
        result["severity"] = finding.get("severity", "Unassessed")
        result["exploitability"] = finding.get("exploitability", "Unassessed")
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


def review_with_llm(findings, state):

    model = get_llm_model()

    tools = [
        lookup_classification,
        review_evidence_quality
    ]

    available_tools = {
        current_tool.name: current_tool
        for current_tool in tools
    }

    model_with_tools = model.bind_tools(tools)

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

    messages = [
        SystemMessage(
            content=(
                "You are a defensive software security "
                "triage agent. Review the supplied "
                "finding summaries. Use available tools "
                "to check classifications and determine "
                "whether human review is needed. "
                "1Do not invent evidence or claim that "
                "unverified findings are confirmed. "
                "Return a JSON object containing a "
                "'reviews' list. Each review must "
                "contain an id and a brief reasoning "
                "field explaining the review decision."
            )
        ),
        HumanMessage(
            content=json.dumps(summaries)
        )
    ]

    for attempt in range(10):

        response = model_with_tools.invoke(messages)

        messages.append(response)

        if not response.tool_calls:

            raw = response.content.strip()

            if raw.startswith("```json"):
                raw = raw[7:]

            if raw.startswith("```"):
                raw = raw[3:]

            if raw.endswith("```"):
                raw = raw[:-3]

            return json.loads(raw.strip())

        for call in response.tool_calls:

            name = call["name"]

            state.update(
                log_event(
                    state,
                    "triage",
                    f"LLM requested tool: {name}"
                )
            )

            if name not in available_tools:

                result = {
                    "error": "Unknown tool"
                }

            else:

                result = available_tools[name].invoke(
                    call["args"]
                )

            state.update(
                log_decision(
                    state,
                    "triage",
                    f"{name} returned {result}"
                )
            )

            messages.append(
                ToolMessage(
                    content=json.dumps(result),
                    tool_call_id=call["id"]
                )
            )

    raise RuntimeError("LLM tool-call limit reached")


def triage_agent(state: AgentState) -> Dict[str, Any]:

    state = state.copy()

    state.update(
        log_event(
            state,
            "triage",
            "Triage agent started"
        )
    )

    if state.get("status") == "failed":
        return state

    findings = state.get("scan_findings", [])

    if not findings:

        state.update(
            log_decision(
                state,
                "triage",
                "No findings to review"
            )
        )

        state["vulnerabilities"] = []

        return state

    vulnerabilities = remove_duplicates(findings)

    state.update(
        log_decision(
            state,
            "triage",
            f"Processed {len(findings)} reports into "
            f"{len(vulnerabilities)} unique findings"
        )
    )

    try:

        if vulnerabilities:

            result = review_with_llm(
                vulnerabilities,
                state
            )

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

                    state.update(
                        log_decision(
                            state,
                            "triage",
                            reasoning
                        )
                    )

    except Exception as error:

        state.update(
            log_error(
                state,
                "triage",
                str(error)
            )
        )

    state["vulnerabilities"] = vulnerabilities

    state.update(
        log_event(
            state,
            "triage",
            "Triage agent finished"
        )
    )

    return state
