import json
import re

from src.core.state import AgentState, log_event, log_decision, log_error
from src.core.scope_guard import enforce_scope
from src.core.llm_client import call_llm_with_retry, load_prompt
from src.tools.sqlmap_wrapper import run_sqlmap
from src.tools.dalfox_wrapper import run_dalfox
from src.tools.goupload_wrapper import run_goupload

# Available tools for scanning
TOOL_MAP = {
    "sqlmap": run_sqlmap,
    "dalfox": run_dalfox,
    "goupload": run_goupload
}

# Candidate endpoints the agent is allowed to choose from
ENDPOINTS = [
    "/rest/products/search",
    "/rest/user/login",
    "/file-upload",
    "/#/track-result",
    "/api/Users",
    "/api/Products",
]

ENDPOINT_PARAMS = {
    "/rest/products/search": {
        "query": "q=test",
    },
    "/rest/user/login": {
        "method": "POST",
        "data": '{"email":"test@juice-sh.op","password":"test"}',
        "headers": "Content-Type: application/json",
    },
    "/file-upload": {},
    "/#/track-result": {
        "query": "id=test",
    },
    "/api/Users": {},
    "/api/Products": {},
}

MAX_ITERATIONS = 6

def _extract_vulnerabilities(result: dict) -> list:
    """Parse raw tool output into structured vulnerability candidates for triage."""
    vulns = []
    tool = result.get("tool")
    endpoint = result.get("endpoint")
    stdout = (result.get("stdout") or "").lower()
    stderr = (result.get("stderr") or "").lower()
    combined = stdout + "\n" + stderr

    # sqlmap indicators
    if tool == "sqlmap":
        if any(k in combined for k in ["injectable", "sql injection", "parameter is vulnerable", "back-end dbms"]):
            severity = "High"
            if "time-based" in combined or "boolean-based" in combined:
                severity = "High"
            vulns.append({
                "tool": tool,
                "endpoint": endpoint,
                "type": "SQL Injection",
                "cwe": "CWE-89",
                "owasp": "A03:2021 Injection",
                "severity": severity,
                "evidence": (result.get("stdout") or "")[:500],
                "confidence": "medium",
                "notes": "Detected via sqlmap keyword match; verify with payload."
            })
        elif "does not seem to be injectable" not in combined and result.get("success"):
            # Partial signal from error patterns
            if "500" in combined or "sqlite" in combined:
                vulns.append({
                    "tool": tool,
                    "endpoint": endpoint,
                    "type": "Potential SQL Injection",
                    "cwe": "CWE-89",
                    "owasp": "A03:2021 Injection",
                    "severity": "Medium",
                    "evidence": (result.get("stdout") or "")[:500],
                    "confidence": "low",
                    "notes": "Error responses or DBMS hints; needs manual confirmation."
                })

    # dalfox indicators
    elif tool == "dalfox":
        if any(k in combined for k in ["xss found", "reflected", "stored xss", "poc"]):
            count_match = re.search(r"xss found (\d+)", combined)
            count = int(count_match.group(1)) if count_match else 1
            if count > 0:
                vulns.append({
                    "tool": tool,
                    "endpoint": endpoint,
                    "type": "Cross-Site Scripting (XSS)",
                    "cwe": "CWE-79",
                    "owasp": "A03:2021 Injection",
                    "severity": "High",
                    "evidence": (result.get("stdout") or "")[:500],
                    "confidence": "medium",
                    "notes": f"dalfox reported {count} XSS finding(s)."
                })

    # goupload / file upload indicators
    elif tool == "goupload":
        if any(k in combined for k in ["vulnerable", "critical", "high", "upload successful", "webshell"]):
            vulns.append({
                "tool": tool,
                "endpoint": endpoint,
                "type": "Unrestricted File Upload",
                "cwe": "CWE-434",
                "owasp": "A04:2021 Insecure Design",
                "severity": "High",
                "evidence": (result.get("stdout") or "")[:500],
                "confidence": "medium",
                "notes": "GoUpload flagged potential upload vulnerability."
            })
        elif "suspect" in combined and result.get("success") is False:
            vulns.append({
                "tool": tool,
                "endpoint": endpoint,
                "type": "Potential File Upload Weakness",
                "cwe": "CWE-434",
                "owasp": "A04:2021 Insecure Design",
                "severity": "Medium",
                "evidence": (result.get("stdout") or "")[:500],
                "confidence": "low",
                "notes": "Suspect findings reported; manual review recommended (Juice Shop upload is constrained)."
            })

    return vulns

def scanner_agent(state: AgentState) -> dict:

    agent = "scanner"
    updates = {}
    current_state = dict(state)

    def record(change):
        updates.update(change)
        current_state.update(change)

    record(log_event(current_state, agent, "Scanner started"))

    try:
        target = state["target_url"].rstrip("/")
        enforce_scope(target)
    except Exception as error:
            record(log_error(current_state, agent, str(error)))
                 
            updates["status"] = "failed"
            return updates
    
    findings = list(state.get("scan_findings", []))
    vulnerabilities = list(state.get("vulnerabilities", []))

    # Load system prompt
    system_prompt = load_prompt("scanner_system.txt")

    for iteration in range(1, MAX_ITERATIONS + 1):
        # Build a brief summary of past findings
        summary = []
        for f in findings[-8:]:
            stdout = f.get("stdout") or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", errors="replace")
            summary.append({
                "tool": f.get("tool"),
                "endpoint": f.get("endpoint"),
                "success": f.get("success"),
                "snippet": stdout[:300],
            })

        user_content = json.dumps({
            "target_url": target,
            "available_tools": list(TOOL_MAP.keys()),
            "endpoints": ENDPOINTS,
            "findings_so_far": summary,
            "iteration": iteration,
            "max_interations": MAX_ITERATIONS,
            "instruction": (
                "Choose the next single tool and single endpoint to scan, "
                "or decide to stop if further scanning is unlikely to help. "
                "Prefer endpoints that have not been thoroughly tested yet. "
                "If a previous scan on an endpoint returned no findings, consider a different tool or a higher-value endpoint."
            ),
        })

        decision = None
        try:
            decision = call_llm_with_retry(system_prompt, user_content, agent)
        except Exception as e:
            record(log_error(current_state, agent, f"LLM decision failed: {e}"))

        # log the decision
        record(log_decision(current_state, agent, decision))


        # Get the agents decision to either run a scan or stop
        action = decision.get("action", "stop")
        if action == "stop":
            record(log_event(current_state, agent, "Scanner decided to stop"))
            break

        # Get the chosen tool and endpoint from the agent
        tool_name = decision.get("tool")
        endpoint = decision.get("endpoint")

        # Verify a valid tool/endpoint was chosen
        if tool_name not in TOOL_MAP or endpoint not in ENDPOINTS:
            record(log_error(current_state, agent, f"Invalid decision: {decision}"))
            continue

        # Run the chosen tool on the chosen endpoint
        try:
            params = ENDPOINT_PARAMS.get(endpoint, {})
            result = TOOL_MAP[tool_name](target, endpoint, **params)
        except Exception as error:
            result = {"success": False, "error": str(error)}

        result = dict(result)
        result.update({
            "tool": tool_name,
            "endpoint": endpoint,
            "iteration": iteration,
        })
        findings.append(result)
        record({"scan_findings": findings})

        # Extract structured vulnerabilities for downstream agents
        new_vulns = _extract_vulnerabilities(result)
        if new_vulns:
            vulnerabilities.extend(new_vulns)
            record({"vulnerabilities": vulnerabilities})
            record(log_event(current_state, agent, f"Extracted {len(new_vulns)} candidate vulnerability(ies) from {tool_name} on {endpoint}"))

        # Check if the scan succeeded and log the result
        if result.get("success"):
            record(log_event(current_state, agent, f"{tool_name} on {endpoint} completed"))
        else:
            record(log_error(current_state, agent, f"{tool_name} on {endpoint} failed: {result.get('error')}"))

    # Log that the scanner agent has finished and update the shared state
    record(log_event(current_state, agent, f"Scanner finished after {len(findings)} findings. {len(vulnerabilities)} candidate vulnerabilities extracted."))
    updates["status"] = "scan_complete"
    updates["scan_findings"] = findings
    updates["vulnerabilities"] = vulnerabilities

    return updates
