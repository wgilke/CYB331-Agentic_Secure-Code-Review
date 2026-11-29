"""
src/tools/goupload_wrapper.py

Wrapper for GoUpload tool called by the scanner agent.
"""

import subprocess
from datetime import datetime, timezone
from src.core.scope_guard import enforce_scope, ScopeViolationError

def run_goupload(target_url: str, endpoint: str) -> dict:
    # Run goupload against a specific endpoint and return the raw output
    # Goupload must be on PATH for the wrapper to work.
    
    full_url = target_url.rstrip("/") + endpoint

    try:
        enforce_scope(full_url)
    except ScopeViolationError as e:
        return {
            "tool": "goupload",
            "endpoint": endpoint,
            "success": False,
            "error": str(e),
            "stdout": "",
            "stderr": "",
            "command": [],
        }

    command = [
        "GoUpload",
        "-u", full_url,
        "-p", "file",          # form field name used by Juice Shop
        "--tech", "nodejs",
    ]

    start = datetime.now(timezone.utc).isoformat()

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=60,
        )
        success = result.returncode == 0
        stdout = result.stdout
        stderr = result.stderr
        returncode = result.returncode
        error = None
    except FileNotFoundError:
        success = False
        stdout = ""
        stderr = ""
        returncode = None
        error = "GoUpload not found on PATH"
    except subprocess.TimeoutExpired:
        success = False
        stdout = ""
        stderr = ""
        returncode = None
        error = "GoUpload timed out"

    end = datetime.now(timezone.utc).isoformat()

    return {
        "tool": "goupload",
        "endpoint": endpoint,
        "command": command,
        "start": start,
        "end": end,
        "success": success,
        "returncode": returncode,
        "error": error,
        "stdout": stdout,
        "stderr": stderr,
    }