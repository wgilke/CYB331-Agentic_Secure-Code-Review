"""
src/tools/fuxploider_wrapper.py
Wrapper for fuxploider tool called by the scanner agent.
Tuned for OWASP Juice Shop /file-upload endpoint (multipart field "file", frequent 204 responses).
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
    # Uses manual form detection because Juice Shop's /file-upload is an API endpoint
    # rather than a classic HTML form page.
    # Pipes input to suppress remaining interactive prompts (e.g. True Regex for code execution).

    # Enforce scope before running fuxploider
    enforce_scope(target_url)

    # Build the full url
    full_url = f"{target_url}{endpoint}"

    # Juice Shop upload endpoint accepts multipart POST with field name "file".
    # 204 No Content is a common success indicator; use a broad not-regex for obvious failures
    # and true-regex that can catch acceptance signals. Non-interactive with -y plus piped input.
    command = [
        "fuxploider",
        "-u", full_url,
        "-m",                          # manual form detection
        "--input-name", "file",        # field name used by Juice Shop
        "--form-action", endpoint,     # direct POST to the endpoint
        "--not-regex", "error|failed|invalid|denied|forbidden",
        "--true-regex", "204|No Content|successfully|uploaded|accepted",
        "-y",                          # non-interactive
        "-T", "4",                     # modest concurrency
        "-v",                          # some verbosity for triage
    ]

    # Run the command
    start = _now()

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            input="n\n",                   # answer remaining interactive prompts (e.g. True Regex)
            timeout=180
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
