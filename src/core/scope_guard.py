"""
src/core/scope_guard.py

The scope guard enforces only the local juice shop is targeted.
Every tool call and agentmust call enforce_scope() before any network action.
"""

from urllib.parse import urlparse


class ScopeViolationError(Exception):
    """Raised when a target is outside the allowed local Juice Shop scope."""
    pass


def is_local_juice_shop(target_url: str) -> bool:
    """
    Return True only if the URL points to a local Juice Shop instance.

    Allowed:
      - host is 127.0.0.1 or localhost
      - port is 3000 (or missing, which we treat as invalid for this project)

    Everything else is rejected.
    """
    if not target_url:
        return False

    try:
        parsed = urlparse(target_url)
    except Exception:
        return False

    host = (parsed.hostname or "").lower()
    port = parsed.port

    if host not in ("127.0.0.1", "localhost"):
        return False

    if port != 3000:
        return False

    return True


def enforce_scope(target_url: str) -> None:
    """
    Raise ScopeViolationError if the target is not a local Juice Shop instance.
    Call this at the start of any function that will make a network request.
    """
    if not is_local_juice_shop(target_url):
        raise ScopeViolationError(
            f"SCOPE VIOLATION: target is not a local Juice Shop instance "
            f"(got: {target_url!r}). Only http://127.0.0.1:3000 or "
            f"http://localhost:3000 is allowed."
        )