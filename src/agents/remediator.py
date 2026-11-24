"""
/src/agents/remediator.py

For each high/critical vulnerability: ask the LLM for a fix, apply it,
restart Juice Shop, re-scan, and mark resolved only if the re-scan is clean.
"""

import json
import pathlib
import subprocess
import time
import urllib.parse
import urllib.request

from src.core import llm_client
from src.tools import dalfox_wrapper, sqlmap_wrapper

REQUIRED_KEYS = {"file_path", "before", "after", "explanation"}

RESTART_CMDS = [
    ["npm", "run", "build:server"],
    ["pm2", "restart", "juice-shop"],
]

# tool name -> (wrapper, text meaning "still vulnerable")
VERIFY_TOOLS = {
    "sqlmap": (sqlmap_wrapper.run_sqlmap, ["is vulnerable", "identified the following injection point"]),
    "dalfox": (dalfox_wrapper.run_dalfox, ["[poc]", "[v]"]),
}

# function to restart Juice Shop
def restart_juice_shop(juice_shop_path, probe_url, timeout = 30):
    for command in RESTART_CMDS:
        subprocess.run(command, cwd = juice_shop_path, check = True, capture_output = True)

    time.sleep(3)
    deadline = time.time() + timeout

    while time.time() < deadline:
        try:
            urllib.request.urlopen(probe_url, timeout = 3).close()
            return True
        except Exception:
            time.sleep(3)
    return False

# Verify that the fix worked by re-scanning the endpoint with the same tool that found the vulnerability
def verify_fix(vuln, target_url, endpoint_url):
    run_tool, vulnerable_markers = VERIFY_TOOLS[vuln["tool"]]
    output = run_tool(target_url, endpoint_url)

    if output.get("error") or not output.get("success"):
        return False, f"scan did not complete: {output.get('error')}"

    text = (output.get("stdout") or "") + (output.get("stderr") or "")

    if any(marker in text.lower() for marker in vulnerable_markers):
        return False, f"finding still present: {text.strip()}"

    return True, f"re-scan clean: {text.strip()}"

# Main agent function: for each high/critical vulnerability, ask the LLM for a fix, apply it, restart Juice Shop, re-scan, and mark resolved only if the re-scan is clean.
def remediator_agent(state):
    # protect against overwriting 
    remediations = list(state.get("remediations", []))
    logs = list(state.get("logs", []))
    decisions = list(state.get("decisions", []))
    errors = list(state.get("errors", []))

    juice_shop_path = state["juice_shop_path"]
    target_url = state["target_url"]
    base = pathlib.Path(juice_shop_path).resolve()

    targets = [v for v in state.get("vulnerabilities", []) if v.get("severity", "").lower() in ("high", "critical")]
    logs.append({"agent": "remediator", "message": f"Processing {len(targets)} high/critical findings"})

    system_prompt = llm_client.load_prompt("remediator_system.txt")

    # main loop checking each vulernability and applying the fix if possible
    for vuln in targets:
        result = {"vuln_id": vuln.get("id"), "status": "pending", "applied": False, "evidence": ""}
        source_path = None
        original_code = None
        endpoint_url = None

        try:
            if vuln["tool"] not in VERIFY_TOOLS:
                result["status"] = "unverifiable"
                remediations.append(result)
                continue

            endpoint_url = urllib.parse.urljoin(target_url, vuln["endpoint"])

            # Read the source file
            source_path = (base / vuln["file_path"]).resolve()
            original_code = source_path.read_text(encoding="utf-8")

            # Ask the LLM for a fix
            user_content = f"Vulnerability:\n{json.dumps(vuln, indent = 2, default = str)}\n\nSource file ({vuln['file_path']}):\n{original_code}"
            proposal = llm_client.call_llm_with_retry(system_prompt, user_content, "remediator")
            decisions.append({"agent": "remediator", "vuln_id": vuln.get("id"), "decision": proposal.get("explanation")})

            # Validate
            if not REQUIRED_KEYS <= proposal.keys():
                raise ValueError(f"missing keys: {REQUIRED_KEYS - proposal.keys()}")
            if original_code.count(proposal["before"]) != 1:
                raise ValueError("'before' must appear exactly once in the file")

            # Apply, restart, verify
            source_path.write_text(original_code.replace(proposal["before"], proposal["after"], 1), encoding = "utf-8")
            result["applied"] = True
            result["patch"] = {"before": proposal["before"], "after": proposal["after"], "explanation": proposal["explanation"]}

            if restart_juice_shop(juice_shop_path, endpoint_url):
                fixed, result["evidence"] = verify_fix(vuln, target_url, endpoint_url)
            else:
                fixed, result["evidence"] = False, "app did not come back up"
            # record the result
            result["status"] = "resolved" if fixed else "failed_verification"

        except Exception as e:
            result["status"] = "error"
            result["evidence"] = f"{type(e).__name__}: {e}"
            errors.append({"agent": "remediator", "vuln_id": vuln.get("id"), "error": result["evidence"]})

        # Roll back anything applied but not verified
        if result["applied"] and result["status"] != "resolved":
            source_path.write_text(original_code, encoding = "utf-8")
            result["applied"] = False
            restart_juice_shop(juice_shop_path, endpoint_url)
       # append the result to the logs and remediations
        logs.append({"agent": "remediator", "message": f"{vuln.get('id')} -> {result['status']}"})
        remediations.append(result)

    return {"remediations": remediations, "logs": logs, "decisions": decisions,
            "errors": errors, "status": "remediation_complete"}