"""
src/tools/fuxploider_wrapper.py
Wrapper for fuxploider tool called by the scanner agent.
"""

import subprocess
from datetime import datetime, timezone
from typing import Any, Dict

from src.core.scope_guard import enforce_scope

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def run_fuxploider(target_url: str, endpoint: str) -> Dict[str, Any]:
    # Run fuxploider against a single file-upload endpoint on the local juice shop instance.
    # Returns a dictionary with the raw output and metadata.

    # Enforce scope before running fuxploider
    enforce_scope(target_url)

    # Build the full url
    full_url = f"{target_url}{endpoint}"

    command = [
        "fuxploider",
        "-u", full_url,
        "--not-regex", ".*",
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
        stdout = e.stdout or ""
        stderr = e.stderr or ""
        returncode = None
    except FileNotFoundError as e:
        success = False
        error = "fuxploider not found on PATH"
        stdout = ""
        stderr = str(e)
        returncode = None

    return {
        "tool": "fuxploider",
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
