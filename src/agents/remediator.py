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
from src.tools import dalfox_wrapper, sqlmap_wrapper, fuxploider_wrapper

REQUIRED_KEYS = {"file_path", "before", "after", "explanation"}
VULN_REQUIRED_KEYS = {"tool", "endpoint", "file_path"}

# tool name -> (wrapper, text meaning "still vulnerable")
VERIFY_TOOLS = {
    "sqlmap": (sqlmap_wrapper.run_sqlmap, ["is vulnerable", "identified the following injection point"]),
    "dalfox": (dalfox_wrapper.run_dalfox, ["[poc]", "[v]"]),
    "fuxploider": (fuxploider_wrapper.run_fuxploider, ["are valid", "tried"]),
}

def _port_pids(port: int = 3000):
    """Return list of PIDs listening on the given port, or empty list."""
    try:
        out = subprocess.check_output(["lsof", "-t", "-i", f":{port}"], text=True, stderr=subprocess.DEVNULL).strip()
        return [p for p in out.splitlines() if p.strip()]
    except subprocess.CalledProcessError:
        return []

def _wait_port_free(port: int = 3000, timeout: int = 15) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not _port_pids(port):
            return True
        time.sleep(0.5)
    return False

def _wait_port_listening(port: int = 3000, timeout: int = 60) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _port_pids(port):
            return True
        time.sleep(1)
    return False

def restart_juice_shop(juice_shop_path, probe_url, timeout=90):
    """
    Kill whatever is listening on port 3000, rebuild, start Juice Shop,
    and wait until it is both listening and responding to HTTP.
    """
    # Print stopping process to the terminal
    print("[REMEDIATOR] Stopping process on port 3000...")

    pids = _port_pids(3000)
    for pid in pids:
        try:
            subprocess.run(["kill", "-9", pid], check=False, capture_output=True)
            # Print killed pid to the terminal
            print(f"[REMEDIATOR] Killed PID {pid} on port 3000")
        except Exception as e:
            # Print kill warning to the terminal
            print(f"[REMEDIATOR] Failed to kill PID {pid}: {e}")

    if not _wait_port_free(3000, timeout=15):
        # Print port still busy to the terminal
        print("[REMEDIATOR] Port 3000 still in use after kill attempt")
        return False

    # Print rebuild start to the terminal
    print("[REMEDIATOR] Rebuilding server...")
    try:
        subprocess.run(
            ["npm", "run", "build:server"],
            cwd=juice_shop_path,
            check=True,
            capture_output=True,
        )
    except subprocess.CalledProcessError as e:
        # Print build failure to the terminal
        print(f"[REMEDIATOR] Build failed: {e}")
        return False

    # Print start to the terminal
    print("[REMEDIATOR] Starting Juice Shop...")
    log_path = "/tmp/juice-shop-restart.log"
    log_file = open(log_path, "w")
    subprocess.Popen(
        ["npm", "start"],
        cwd=juice_shop_path,
        stdout=log_file,
        stderr=log_file,
        start_new_session=True,
    )

    if not _wait_port_listening(3000, timeout=45):
        # Print not listening to the terminal
        print(f"[REMEDIATOR] Juice Shop did not bind to port 3000 (see {log_path})")
        return False

    # Wait until the server answers HTTP
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(probe_url, timeout=3).close()
            # Print success to the terminal
            print("[REMEDIATOR] Juice Shop is back up")
            return True
        except Exception:
            time.sleep(2)

    # Print failure to the terminal
    print(f"[REMEDIATOR] Juice Shop did not respond in time (see {log_path})")
    return False

def verify_fix(vuln, target_url, source_path=None, original_vulnerable_snippet=None):
    """
    Prefer a fast string check when we know the exact vulnerable code.
    Fall back to a full tool re-scan only if the string is still present
    or we don't have a snippet to check.
    """
    # Fast path: string check
    if source_path and original_vulnerable_snippet:
        try:
            current = source_path.read_text(encoding="utf-8")
            if original_vulnerable_snippet not in current:
                # Print string-check success to the terminal
                print("[REMEDIATOR] String check passed: vulnerable snippet removed")
                return True, "string check: vulnerable snippet no longer present"
            else:
                # Print string-check miss to the terminal
                print("[REMEDIATOR] String check: vulnerable snippet still present, falling back to tool scan")
        except Exception as e:
            # Print string-check error to the terminal
            print(f"[REMEDIATOR] String-check failed ({e}), falling back to tool scan")

    # Slow path: original tool re-scan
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
                fixed, result["evidence"] = verify_fix(
                    vuln,
                    target_url,
                    source_path=source_path,
                    original_vulnerable_snippet=proposal.get("before"),
                )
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
