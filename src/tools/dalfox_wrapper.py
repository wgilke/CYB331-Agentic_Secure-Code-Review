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
    # Slightly more aggressive defaults for better XSS coverage on Juice Shop.

    # Enforce scope before running dalfox
    enforce_scope(target_url)

    # Build full url
    full_url = f"{target_url}{endpoint}"
    if query:
        full_url += "?" + query

    # Build the command (no --silence so diagnostic output is available)
    command = [
        "dalfox",
        "scan",
        full_url,
        "--no-color",
        "--timeout", "45",
        "--workers", "8",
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
    except subprocess.TimeoutExpired as e:
        success = False
        error = "timeout"
        stdout = e.stdout.decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        stderr = e.stderr.decode("utf-8", errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        returncode = None
    except FileNotFoundError as e:
        success = False
        error = "dalfox not found on PATH"
        stdout = ""
        stderr = ""
        returncode = None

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
