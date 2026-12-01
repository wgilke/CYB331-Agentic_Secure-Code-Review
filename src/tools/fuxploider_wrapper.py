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

    # Build the command
    command = [
        "fuxploider",
        "-u", full_url,  # URL
        "-m",  # Manual form detection
        "--input-name", "file", # Name of input file
        "--form-action", endpoint, # Action attribute of the form
        "--not-regex", "error|failed|invalid|denied|forbidden", # Detect failed requests
        "--true-regex", "204|No Content|successfully|uploaded|accepted",  # Detect successful requests
        "-y", # Keep testing after finding a successful entry point
        "-T", "4", # Number of paralell threads
        "-v", # Enables verbose logging
    ]

    # Run the command
    start = _now()

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            input="n\nn\n",   # Answer any interactive prompts
            timeout=180
        )
        success = result.returncode == 0
        error = None
        stdout = result.stdout or ""
        stderr = result.stderr or ""
        text = (stdout + stderr).lower()
        # Success if exit code is 0 or the detection summary can be found.
        success = result.returncode == 0 or "are valid" in text or "tried" in text
        returncode = result.returncode
    # Handle if fuxploider times out before completion
    except subprocess.TimeoutExpired as e:
        success = False
        error = "timeout"
        stdout = e.stdout.decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        stderr = e.stderr.decode("utf-8", errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        returncode = None
    # Handle if fuxploider is not found on PATH
    except FileNotFoundError as e:
        success = False
        error = "fuxploider not found on PATH"
        stdout = ""
        stderr = str(e)
        returncode = None

    # Build and return dictionary with the results.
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
