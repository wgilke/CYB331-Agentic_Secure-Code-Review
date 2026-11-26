from urllib.parse import urlsplit

from src.core.state import AgentState, log_event, log_error
from src.core.scope_guard import enforce_scope
from src.tools.sqlmap_wrapper import run_sqlmap
from src.tools.dalfox_wrapper import run_dalfox
from src.tools.fuxploider_wrapper import run_fuxploider


SCANS = [
    ("sqlmap", run_sqlmap, "/rest/products/search?q=juice"), 
    ("dalfox", run_dalfox, "/rest/products/search?q=juice"),
    ("fuxploider", run_fuxploider, "/file-upload")
]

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

        url = urlsplit(target)

        if (url.scheme != "http" or url.username or url.password
            or url.path or url.query or url.fragment):
            raise ValueError("target must be a local Juice Shop root URL")
    except Exception as error:
        record(log_error(current_state, agent, str(error)))
             
        updates["status"] = "failed"
        return updates

    findings = list(state.get("scan_findings", []))
    successes = 0

    for scan in SCANS:
        tool = scan[0]
        runner = scan[1]
        endpoint = scan[2]

        try:
            result = runner(target, endpoint)

            if not isinstance(result, dict):
                raise TypeError(f"{tool}returned invalid input")

        except Exception as error:
            result = {"success": False, "error": str(error)}

        result = dict(result)

        for key in ("stdout", "stderr"):
            if isinstance(result.get(key), bytes):
                result[key] = result[key].decode("utf-8", errors = "replace")


        result.update({
            "tool" : tool,
            "endpoint" : endpoint,
            "url" : target + endpoint
        })
        
        findings.append(result)
        record({"scan_findings" : findings})

        if result.get("success"):
            successes += 1
            record(log_event(current_state, agent, f"{tool} completed"))

        else:
            message = (
                result.get("error") or
                result.get("stderr") or
                "unknown error"
            )

            record(log_error(current_state, agent, f"{tool} failed: {message}"))

    record (log_event(current_state, agent, f"Scanner finished: {successes}/{len(SCANS)} completed"))

    
        
    if successes:
        updates["status"] = "running"
    else:
        updates["status"] = "failed"
    return updates