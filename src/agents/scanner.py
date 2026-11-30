import json
import inspect

from src.core.state import AgentState, log_event, log_decision, log_error
from src.core.scope_guard import enforce_scope
from src.core.llm_client import call_llm_with_retry, load_prompt
from src.tools.sqlmap_wrapper import run_sqlmap
from src.tools.dalfox_wrapper import run_dalfox
from src.tools.fuxploider_wrapper import run_fuxploider

# Available tools for scanning
TOOL_MAP = {
    "sqlmap": run_sqlmap,
    "dalfox": run_dalfox,
    "fuxploider": run_fuxploider
}

# Candidate endpoints the agent is allowed to choose from
ENDPOINTS = [
    "/rest/products/search",
    "/rest/user/login",
    "/file-upload",
    "/#/search",
    "/#/track-result",
    "/api/Users",
    "/api/Products",
]

# Extra parameters (query string, method, body, headers) needed by certain endpoints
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
    "/#/search": {
        "query": "q=test",
    },
    "/#/track-result": {
        "query": "id=test",
    },
    "/api/Users": {},
    "/api/Products": {},
}

# Hard limit on how many tool calls the scanner may make
MAX_ITERATIONS = 6

def _filter_kwargs(func, params: dict) -> dict:
    """Only pass keyword arguments that the target function actually accepts."""
    try:
        sig = inspect.signature(func)
        return {k: v for k, v in params.items() if k in sig.parameters}
    except (ValueError, TypeError):
        return params

def scanner_agent(state: AgentState) -> dict:
    """
    Scanning agent for the agentic secure-code review pipeline.
    Uses an LLM to decide which tool and endpoint to scan next,
    based on findings collected so far. Raw tool output is stored
    for the triage agent to parse.
    """

    agent = "scanner"
    updates = {}
    current_state = dict(state)

    # Helper to record state changes and keep a local working copy in sync
    def record(change):
        updates.update(change)
        current_state.update(change)

    record(log_event(current_state, agent, "Scanner started"))
    # Print scanner start to the terminal
    print("[SCANNER] Starting scanner agent")

    # Validate that the target is a local Juice Shop instance
    try:
        target = state["target_url"].rstrip("/")
        enforce_scope(target)
    except Exception as error:
        record(log_error(current_state, agent, str(error)))
        updates["status"] = "failed"
        return updates

    # Print target and max iterations to the terminal
    print(f"[SCANNER] Target: {target}")
    print(f"[SCANNER] Max iterations: {MAX_ITERATIONS}")

    # Load any findings that already exist in shared state
    findings = list(state.get("scan_findings", []))

    # Load system prompt
    system_prompt = load_prompt("scanner_system.txt")

    for iteration in range(1, MAX_ITERATIONS + 1):
        # Print iteration start to the terminal
        print(f"[SCANNER] Iteration {iteration}/{MAX_ITERATIONS} – asking LLM for next action...")

        # Build a brief summary of past findings for the LLM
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

        # Package the current context for the LLM decision call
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

        # Log the decision
        record(log_decision(current_state, agent, decision))

        # Get the agent's decision to either run a scan or stop
        action = decision.get("action", "stop") if decision else "stop"
        tool_name = decision.get("tool") if decision else None
        endpoint = decision.get("endpoint") if decision else None

        # Print decision to the terminal
        print(f"[SCANNER] Decision: action={action}, tool={tool_name}, endpoint={endpoint}")

        if action == "stop":
            record(log_event(current_state, agent, "Scanner decided to stop"))
            # Print stop decision to the terminal
            print("[SCANNER] LLM decided to stop scanning")
            break

        # Verify a valid tool/endpoint was chosen
        if tool_name not in TOOL_MAP or endpoint not in ENDPOINTS:
            record(log_error(current_state, agent, f"Invalid decision: {decision}"))
            continue

        # Print tool run start to the terminal
        print(f"[SCANNER] Running {tool_name} against {endpoint}...")

        # Run the chosen tool on the chosen endpoint
        # Filter kwargs so tools only receive parameters they accept (avoids unexpected keyword errors)
        try:
            params = ENDPOINT_PARAMS.get(endpoint, {})
            func = TOOL_MAP[tool_name]
            filtered = _filter_kwargs(func, params)
            result = func(target, endpoint, **filtered)
        except Exception as error:
            result = {"success": False, "error": str(error)}

        # Attach metadata and store the raw result
        result = dict(result)
        result.update({
            "tool": tool_name,
            "endpoint": endpoint,
            "iteration": iteration,
        })
        findings.append(result)
        record({"scan_findings": findings})

        # Check if the scan succeeded and log the result
        status = "SUCCESS" if result.get("success") else f"FAILED ({result.get('error')})"
        # Print tool result to the terminal
        print(f"[SCANNER] {tool_name} on {endpoint} → {status}")

        if result.get("success"):
            record(log_event(current_state, agent, f"{tool_name} on {endpoint} completed"))
        else:
            record(log_error(current_state, agent, f"{tool_name} on {endpoint} failed: {result.get('error')}"))

    # Log that the scanner agent has finished and update the shared state
    # Raw findings are left for the triage agent to parse and structure.
    record(log_event(current_state, agent, f"Scanner finished after {len(findings)} findings."))
    # Print scanner finish summary to the terminal
    print(f"[SCANNER] Finished. Total raw findings collected: {len(findings)}")
    updates["status"] = "scan_complete"
    updates["scan_findings"] = findings

    return updates
