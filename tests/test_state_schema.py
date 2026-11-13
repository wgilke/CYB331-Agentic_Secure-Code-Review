"""
tests/test_state_schema.py

Tests for AgentState without using agents.
"""

import json
from pathlib import Path


from src.core.state import AgentState, initialise_state, log_event, log_decision, log_error, save_state_to_disk


def test_initialise_state_has_required_fields():
    state = initialise_state("http://127.0.0.1:3000", "./juice-shop-fork")
    assert state["target_url"] == "http://127.0.0.1:3000"
    assert state["juice_shop_path"] == "./juice-shop-fork"
    assert state["status"] == "pending"
    assert state["scan_findings"] == []
    assert state["vulnerabilities"] == []
    assert state["remediations"] == []
    assert state["decisions"] == []
    assert state["logs"] == []
    assert state["errors"] == []
    assert "session_id" in state
    assert "timestamp" in state


def test_log_helpers_return_partial_updates():
    state = initialise_state("http://127.0.0.1:3000", "./juice-shop-fork")

    log_update = log_event(state, "scanner", "Starting scan")
    assert "logs" in log_update
    assert len(log_update["logs"]) == 1
    assert log_update["logs"][0]["agent"] == "scanner"
    assert log_update["logs"][0]["message"] == "Starting scan"

    decision_update = log_decision(state, "scanner", {"tool": "sqlmap", "endpoint": "/login"})
    assert "decisions" in decision_update
    assert decision_update["decisions"][0]["decision"]["tool"] == "sqlmap"

    error_update = log_error(state, "orchestrator", "Scope violation")
    assert "errors" in error_update
    assert "Scope violation" in error_update["errors"][0]["error"]


def test_save_state_to_disk(tmp_path: Path):
    print(f"Temporary directory: {tmp_path}")
    state = initialise_state("http://127.0.0.1:3000", "./juice-shop-fork")
    out = tmp_path / "state.json"

    save_state_to_disk(state, out)

    assert out.exists()
    loaded = json.loads(out.read_text())
    assert loaded["target_url"] == "http://127.0.0.1:3000"
    assert loaded["status"] == "pending"