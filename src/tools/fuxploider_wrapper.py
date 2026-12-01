"""
src/tools/fuxploider_wrapper.py
Wrapper for fuxploider tool called by the scanner agent.
"""

import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urljoin, urlsplit

from src.core.scope_guard import ScopeViolationError, enforce_scope

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def run_fuxploider(target_url: str, endpoint: str) -> Dict[str, Any]:
    # Run fuxploider against a single file-upload endpoint on the local juice shop instance.
    # Returns a dictionary with the raw output and metadata.

    # Enforce scope before running fuxploider
    enforce_scope(target_url)

    # Fuxploider resolves the form action as a URL; it must stay local too.
    parsed_endpoint = urlsplit(endpoint)
    if (not endpoint.startswith("/") or endpoint.startswith("//")
            or parsed_endpoint.scheme or parsed_endpoint.netloc
            or "\\" in endpoint or any(c in endpoint for c in "\r\n\t")):
        raise ScopeViolationError(f"SCOPE VIOLATION: invalid endpoint {endpoint!r}")
    full_url = urljoin(target_url.rstrip("/") + "/", endpoint)
    enforce_scope(full_url)

    script_path = os.environ.get("FUXPLOIDER_PATH")
    if script_path:
        script = Path(script_path).expanduser().resolve()
        executable = [sys.executable, str(script)]
        cwd = str(script.parent)
    else:
        executable = ["fuxploider"]
        cwd = None

    # Build the command
    command = executable + [
        "-u", full_url,  # URL
        "-m",  # Manual form detection
        "--input-name", "file", # Name of input file
        "--form-action", endpoint, # Action attribute of the form
        "--not-regex", "(?i)error|failed|invalid|denied|forbidden",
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
        if result.returncode != 0:
            error = f"fuxploider exited with code {result.returncode}"
        elif "No valid extension found." in stdout + stderr:
            error = "No valid extension found; fuxploider stopped before payload testing."
        else:
            error = None
        success = error is None
    # Handle if fuxploider times out before completion
    except subprocess.TimeoutExpired as e:
        success = False
        error = "timeout"
        stdout = e.stdout.decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        stderr = e.stderr.decode("utf-8", errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        returncode = None
    # Handle if fuxploider is not found on PATH
    except OSError as e:
        success = False
        error = f"Could not start fuxploider: {e}"
        stdout = ""
        stderr = str(e)
        returncode = None

    # The scanner and triage consume stdout, but fuxploider logs its findings to stderr.
    combined_output = re.sub(
        r"\x1b\[[0-?]*[ -/]*[@-~]", "",
        "\n".join(part for part in (stderr, stdout) if part),
    )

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
        "stdout": combined_output,
        "stderr": stderr
    }
