"""
/src/tools/dalfox_wrapper.py
Wrapper for dalfox tool called by the scanner agent.
"""

import subprocess
from datetime import datetime, timezone
from typing import Any, Dict

from src.core.scope_guard import enforce_scope

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def run_dalfox(target_url: str, endpoint: str, query: str = None) -> Dict[str, Any]:
    # Run dalfox against a single endpoint on the local juice shop instance.
    # Returns a dictionary with the raw output and metadata.

    # Enforce scope before running dalfox
    enforce_scope(target_url)

    # Build full url
    full_url = f"{target_url}{endpoint}"
    if query:
        full_url += "?" + query

    # Build the command
    command = [
        "dalfox",
        "scan", # Tells dalfox to perform a full XSS scan on the url
        full_url, # URL
        "--no-color", # Disable color coding in output
        "--timeout", "45", # Requests timeout after 45 seconds
        "--workers", "8", # Number of concurrent workers
    ]

    # Run the command
    start = _now()

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=300
        )
        success = result.returncode == 0
        error = None
        stdout = result.stdout
        stderr = result.stderr
        returncode = result.returncode
    # Handle if the tool times out before completion
    except subprocess.TimeoutExpired as e:
        success = False
        error = "timeout"
        stdout = e.stdout.decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        stderr = e.stderr.decode("utf-8", errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        returncode = None
    # Handle if the tool is not found on PATH
    except FileNotFoundError as e:
        success = False
        error = "dalfox not found on PATH"
        stdout = ""
        stderr = ""
        returncode = None

    # Build and return dictionary with the tool output
    return {
        "tool": "dalfox",
        "endpoint": endpoint,
        "command": command,
        "start": start,
        "end": _now(),
        "success": success,
        "returncode": returncode,
        "error": error,
        "stdout": stdout,
        "stderr": stderr
    }
