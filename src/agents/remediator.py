"""
/src/agents/remediator.py

For each high/critical vulnerability: ask the LLM for a fix, apply it,
restart Juice Shop, re-scan, and mark resolved only if the re-scan is clean.
"""

import json
import pathlib
import subprocess
import time
import urllib.request

# reuse the scanner's request params
from src.agents.scanner import ENDPOINT_PARAMS
from src.core import llm_client
#use the shared logging helpers
from src.core.state import log_event, log_decision, log_error
from src.tools import dalfox_wrapper, sqlmap_wrapper

REQUIRED_KEYS = {"file_path", "before", "after", "explanation"}
VULN_REQUIRED_KEYS = {"tool", "endpoint", "file_path"}

# tool name -> (wrapper, text meaning "still vulnerable")
VERIFY_TOOLS = {
    "sqlmap": (sqlmap_wrapper.run_sqlmap, ["is vulnerable", "identified the following injection point"]),
    "dalfox": (dalfox_wrapper.run_dalfox, ["[poc]", "[v]"]),
}

def restart_juice_shop(juice_shop_path, probe_url, timeout=90):
    """
    Stop any running Juice Shop Node process, rebuild, then start it again
    and wait until it responds.
    """
    # Print stopping process to the terminal
    print("[REMEDIATOR] Stopping existing Juice Shop process...")

    # Kill any node process whose command line contains "juice-shop"
    # (works for `npm start` / `node build/app` launched from the fork)
    try:
        subprocess.run(
            ["pkill", "-f", "juice-shop"],
            check=False,          # don't fail if nothing was running
            capture_output=True,
        )
    except Exception as e:
        # Print pkill warning to the terminal
        print(f"[REMEDIATOR] pkill warning: {e}")

    time.sleep(2)  # give the process a moment to exit

    # Print rebuild start to the terminal
    print("[REMEDIATOR] Rebuilding server...")
    subprocess.run(
        ["npm", "run", "build:server"],
        cwd=juice_shop_path,
        check=True,
        capture_output=True,
    )

    # Print start to the terminal
    print("[REMEDIATOR] Starting Juice Shop...")
    # Start in the background so the remediator can continue
    subprocess.Popen(
        ["npm", "start"],
        cwd=juice_shop_path,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,   # detach so it survives if the parent exits
    )

    # Wait until the server answers
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(probe_url, timeout=3).close()
            # Print success to the terminal
            print("[REMEDIATOR] Juice Shop is back up")
            return True
        except Exception:
            time.sleep(3)

    # Print failure to the terminal
    print("[REMEDIATOR] Juice Shop did not come back up in time")
    return False

# Verify that the fix worked by re-scanning the endpoint with the same tool that found the vulnerability
def verify_fix(vuln, target_url):
    run_tool, vulnerable_markers = VERIFY_TOOLS[vuln["tool"]]
    output = run_tool(target_url, vuln["endpoint"], **ENDPOINT_PARAMS.get(vuln["endpoint"], {}))

    if output.get("error") or not output.get("success"):
        return False, f"scan did not complete: {output.get('error')}"

    text = (output.get("stdout") or "") + (output.get("stderr") or "")

    # report the finding as still present if any of the vulnerable markers are found in the output text
    if any(marker in text.lower() for marker in vulnerable_markers):
        return False, f"finding still present: {text.strip()}"

    return True, f"re-scan clean: {text.strip()}"

# Main agent function: for each high/critical vulnerability, ask the LLM for a fix, apply it, restart Juice Shop, re-scan, and mark resolved only if the re-scan is clean.
def remediator_agent(state):
    # protect against overwriting 
    state = dict(state)
    remediations = list(state.get("remediations", []))

    juice_shop_path = state["juice_shop_path"]
    target_url = state["target_url"].rstrip("/")
    base = pathlib.Path(juice_shop_path).resolve()

    # skip any vulnerabilities that are not high or critical severity, and log how many are being processed
    targets = [v for v in state.get("vulnerabilities", []) if isinstance(v, dict) and str(v.get("severity") or "").lower() in ("high", "critical")]
    state.update(log_event(state, "remediator", f"Processing {len(targets)} high/critical findings"))
    # Print remediator start to the terminal
    print("[REMEDIATOR] Starting remediator agent")
    # Print high/critical count to the terminal
    print(f"[REMEDIATOR] High/critical findings to process: {len(targets)}")

    system_prompt = llm_client.load_prompt("remediator_system.txt")

    # main loop checking each vulernability and applying the fix if possible
    for vuln in targets:
        # Print current vulnerability to the terminal
        print(f"[REMEDIATOR] Processing {vuln.get('type', 'unknown')} on {vuln.get('endpoint')} (file: {vuln.get('file_path')})")

        # a vulnerability missing required fields is skipped instead of crashing
        if not VULN_REQUIRED_KEYS <= vuln.keys():
            state.update(log_error(state, "remediator", f"{vuln.get('id')}: missing keys {sorted(VULN_REQUIRED_KEYS - vuln.keys())}"))
            remediations.append({"vuln_id": vuln.get("id"), "status": "skipped", "applied": False, "evidence": "missing required fields"})
            continue

        result = {"vuln_id": vuln.get("id"), "status": "pending", "applied": False, "evidence": ""}
        source_path = None
        original_code = None

        # try block to catch any errors during the remediation process, log them, and continue with the next vulnerability
        try:
            if vuln["tool"] not in VERIFY_TOOLS:
                result["status"] = "unverifiable"
                remediations.append(result)
                continue

            # Read the source file
            source_path = (base / vuln["file_path"]).resolve()
            # block file_path values that escape the Juice Shop folder
            if not source_path.is_relative_to(base):
                raise ValueError("file_path is outside juice_shop_path")
            original_code = source_path.read_text(encoding="utf-8")

            # Ask the LLM for a fix
            user_content = f"Vulnerability:\n{json.dumps(vuln, indent = 2, default = str)}\n\nSource file ({vuln['file_path']}):\n{original_code}"
            proposal = llm_client.call_llm_with_retry(system_prompt, user_content, "remediator")
            state.update(log_decision(state, "remediator", f"{vuln.get('id')}: {proposal.get('explanation')}"))
            # Print LLM proposal to the terminal
            print(f"[REMEDIATOR] LLM proposed patch for {vuln.get('file_path')}")

            # Validate
            if not REQUIRED_KEYS <= proposal.keys():
                raise ValueError(f"missing keys: {REQUIRED_KEYS - proposal.keys()}")
            if original_code.count(proposal["before"]) != 1:
                raise ValueError("'before' must appear exactly once in the file")

            # Apply, restart, verify
            source_path.write_text(original_code.replace(proposal["before"], proposal["after"], 1), encoding = "utf-8")
            result["applied"] = True
            result["patch"] = {"before": proposal["before"], "after": proposal["after"], "explanation": proposal["explanation"]}

            # Print restart start to the terminal
            print("[REMEDIATOR] Applying patch and restarting Juice Shop...")

            if restart_juice_shop(juice_shop_path, target_url):
                fixed, result["evidence"] = verify_fix(vuln, target_url)
            else:
                fixed, result["evidence"] = False, "app did not come back up"
            # record the result
            result["status"] = "resolved" if fixed else "failed_verification"
            # Print verification result to the terminal
            print(f"[REMEDIATOR] Verification result: {result['status']}")

        except Exception as e:
            result["status"] = "error"
            result["evidence"] = f"{type(e).__name__}: {e}"
            state.update(log_error(state, "remediator", f"{vuln.get('id')}: {result['evidence']}"))

        # Roll back anything applied but not verified
        if result["applied"] and result["status"] != "resolved":
            # Print rollback to the terminal
            print("[REMEDIATOR] Verification failed – rolling back changes")
            source_path.write_text(original_code, encoding = "utf-8")
            result["applied"] = False
            # catch and log any errors during the rollback restart
            try:
                restart_juice_shop(juice_shop_path, target_url)
            except Exception as e:
                state.update(log_error(state, "remediator", f"{vuln.get('id')}: rollback restart failed: {e}"))
       # append the result to the logs and remediations
        state.update(log_event(state, "remediator", f"{vuln.get('id')} -> {result['status']}"))
        remediations.append(result)
    # return the updated state with remediations, logs, decisions, errors, and a status indicating completion
    # Print remediator finish summary to the terminal
    print(f"[REMEDIATOR] Finished. Processed {len(remediations)} items")
    return {"remediations": remediations, "logs": state.get("logs", []), "decisions": state.get("decisions", []),
            "errors": state.get("errors", []), "status": "remediation_complete"}
