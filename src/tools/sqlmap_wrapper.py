"""
src/tools/sqlmap_wrapper.py
Wrapper for sqlmap tool called by the scanner agent.
"""

import subprocess
from datetime import datetime, timezone
from typing import Dict, Any

from src.core.scope_guard import enforce_scope


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def run_sqlmap(target_url: str, endpoint: str, method: str = "GET", 
               data: str = None, headers: str = None, query: str = None) -> Dict[str, Any]:
    # Run sqlmap against a single endpoint on the local juice shop instance.
    # Returns a dictionary with the raw output and metadata.
    # Tuned for Juice Shop (SQLite, JSON endpoints) with higher level/risk and explicit DBMS.
    # Accepts optional query string so endpoints like /rest/products/search?q=test work.
    # --flush-session ensures each run starts fresh and does not resume previous findings.
    # --answers auto-responds to common prompts so the tool confirms the injection and exits
    # instead of continuing into slow UNION tests that often hit the hard timeout.

    # Enforce scope before running sqlmap
    enforce_scope(target_url)

    full_url = f"{target_url}{endpoint}"
    if query:
        full_url += "?" + query

    # Build the command — raised level/risk and force SQLite for better detection on Juice Shop
    # Reduced delay and overall timeout for faster test runs; still aggressive enough for known Juice Shop SQLi
    command = [
        "sqlmap",
        "-u", full_url,
        "--batch",
        "--flush-session",
        "--level=3",
        "--risk=2",
        "--dbms=sqlite",
        "--timeout=10",
        "--retries=1",
        "--threads=1",
        "--ignore-code=401,500",
        "--delay=0.5",
        "--technique=BEUST",
        "--answers=for the remaining tests, do you want to include all tests for 'SQLite' extending provided level (3) and risk (2) values?=N,injection not exploitable with NULL values. Do you want to try with a random integer value for option '--union-char'?=N",
    ]
    # Add additional data/headers if supplied by the agent
    if data:
        command.extend(["--data", data])
    if headers:
        command.extend(["--headers", headers])

    # Longer hard timeout when data/query is present so login SQLi can finish and print the summary
    hard_timeout = 300 if (data or query) else 90

    # Run the command
    start = _now()

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=hard_timeout
        )
    except subprocess.TimeoutExpired as e:
        return {
            "tool": "sqlmap",
            "endpoint": endpoint,
            "command": command,
            "start": start,
            "end": _now(),
            "success": False,
            "error": "timeout",
            "stdout": e.stdout.decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""),
            "stderr": e.stderr.decode("utf-8", errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or ""),
        }
    except FileNotFoundError as e:
        return {
            "tool": "sqlmap",
            "endpoint": endpoint,
            "command": command,
            "start": start,
            "end": _now(),
            "success": False,
            "error": "sqlmap not found on PATH",
            "stdout": e.stdout or "",
            "stderr": e.stderr or "",
        }

    return {
        "tool": "sqlmap",
        "endpoint": endpoint,
        "command": command,
        "start": start,
        "end": _now(),
        "success": result.returncode == 0,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }
