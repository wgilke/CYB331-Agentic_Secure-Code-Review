"""
src/core/finding_parser.py

Converts raw scanner tool output into structured findings that triage
and the remediator can consume.

For a class project targeting a known application (OWASP Juice Shop)
we use endpoint + tool mappings plus simple stdout markers. This is
sufficient for the three in-scope vulnerability classes and keeps the
pipeline deterministic for demos.
"""

from typing import Any, Dict, List

# Known high-value endpoints in Juice Shop and the files that contain
# the vulnerable code. Paths are relative to the juice-shop root.
ENDPOINT_MAP = {
    "/rest/user/login": {
        "type": "SQL Injection",
        "severity": "critical",
        "file_path": "routes/login.ts",
        "parameter": "email",
        "method": "POST",
    },
    "/rest/products/search": {
        "type": "SQL Injection",
        "severity": "high",
        "file_path": "routes/search.ts",
        "parameter": "q",
        "method": "GET",
    },
    "/#/search": {
        "type": "XSS",
        "severity": "high",
        "file_path": "frontend/src/app/search-result/search-result.component.ts",
        "parameter": "q",
        "method": "GET",
    },
    "/#/track-result": {
        "type": "XSS",
        "severity": "high",
        "file_path": "frontend/src/app/track-result/track-result.component.ts",
        "parameter": "id",
        "method": "GET",
    },
    "/file-upload": {
        "type": "File Upload",
        "severity": "high",
        "file_path": "routes/fileUpload.ts",
        "parameter": "file",
        "method": "POST",
    },
}

# Markers that indicate a tool actually found something interesting
VULN_MARKERS = {
    "sqlmap": ["is vulnerable", "identified the following injection point", "injectable"],
    "dalfox": ["[poc]", "[v]", "xss", "vulnerable"],
    "fuxploider": ["uploaded", "success", "vulnerable", "bypassed"],
}


def _looks_vulnerable(tool: str, stdout: str, stderr: str) -> bool:
    text = (stdout or "") + (stderr or "")
    text = text.lower()
    markers = VULN_MARKERS.get(tool, [])
    return any(m in text for m in markers)


def parse_scan_findings(raw_findings: List[Dict[str, Any]], target_url: str) -> List[Dict[str, Any]]:
    """
    Turn raw scanner results into structured findings that triage expects.
    Only findings that match a known endpoint + tool and show vulnerability
    markers are emitted. Everything else is left for manual review.
    """
    structured = []
    target_url = target_url.rstrip("/")

    for raw in raw_findings:
        if not isinstance(raw, dict):
            continue

        tool = raw.get("tool")
        endpoint = raw.get("endpoint")
        success = raw.get("success")

        if not tool or not endpoint or success is False:
            continue

        mapping = ENDPOINT_MAP.get(endpoint)
        if not mapping:
            continue

        stdout = raw.get("stdout") or ""
        stderr = raw.get("stderr") or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")

        if not _looks_vulnerable(tool, stdout, stderr):
            continue

        # Build a structured finding
        finding = {
            "type": mapping["type"],
            "url": f"{target_url}{endpoint}",
            "tool": tool,
            "endpoint": endpoint,
            "severity": mapping["severity"],
            "file_path": mapping["file_path"],
            "parameter": mapping.get("parameter"),
            "method": mapping.get("method", "GET"),
            "evidence": (stdout + "\n" + stderr)[:1500],
            "raw_success": success,
            "iteration": raw.get("iteration"),
        }
        structured.append(finding)

    return structured
