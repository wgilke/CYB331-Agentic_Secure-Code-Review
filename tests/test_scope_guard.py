"""tests/test_scope_guard.py

Tests scope guard functionaility.
"""
import pytest

from src.core.scope_guard import enforce_scope, is_local_juice_shop, ScopeViolationError

VALID_URLS = [
        "http://127.0.0.1:3000",
        "http://localhost:3000"
    ]

"""Test enforce_scope() with valid local Juice Shop URLs."""
def test_is_local_juice_shop():
    # Test valid urls
    for url in VALID_URLS:
        assert (is_local_juice_shop(url) is True), f"Expected {url} to be valid local Juice Shop URL."

    # Test bad URL
    assert is_local_juice_shop("http://example.com") is False
    # Test correct IP but wrong port
    assert is_local_juice_shop("http://127.0.0.1:443") is False
    # Test correct port but wrong IP
    assert is_local_juice_shop("http://192.168.200.100:3000") is False

def test_enforce_scope_valid_urls():
    for url in VALID_URLS:
        try:
            enforce_scope(url)
        except ScopeViolationError:
            assert False, f"enforce_scope() raised ScopeViolationError for valid URL: {url}"

def test_enforce_scope_invalid_urls():
    with pytest.raises(ScopeViolationError):
        # Test bad url
        enforce_scope("http://example.com")
        # Test correct IP but wrong port
        enforce_scope("http://127.0.0.1:443")
        # Test correct port but wrong IP
        enforce_scope("http://192.168.200.100:3000")