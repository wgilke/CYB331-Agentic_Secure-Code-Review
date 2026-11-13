"""
src/core/state.py

Shared State file initialzed by the Orchestrator and passsed to each agent.
the state stores the output from each agent.
"""

from importlib.resources import path
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, TypedDict

class AgentState(TypedDict, total=False):

    # Meta data
    session_id: str
    timestamp: str
    target_url: str
    juice_shop_path: str
    status: str

    # Agent outputs
    scan_findings: List[Dict[str, Any]]
    vulnerabilities: List[Dict[str, Any]]
    remediations: List[Dict[str, Any]]

    # Operational data
    decisions: List[Dict[str, Any]]
    logs: List[Dict[str, Any]]
    errors: List[Dict[str, Any]]

def initialise_state(target_url: str, juice_shop_path: str) -> AgentState:
    # Initialize the state with default values.
    now = datetime.now(timezone.utc).isoformat()
    return AgentState(
        session_id=str(uuid.uuid4()),
        timestamp=now,
        target_url=target_url,
        juice_shop_path=juice_shop_path,
        status="pending",
        scan_findings=[],
        vulnerabilities=[],
        remediations=[],
        decisions=[],
        logs=[],
        errors=[],
    )

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def log_event(state: AgentState, agent: str, message: str) -> Dict[str, Any]:
    # Return a partial state update with a new log entry.
    entry = {"time": _now(), "agent": agent, "message": message}
    return {"logs": state.get("logs", []) + [entry]}

def log_decision(state: AgentState, agent: str, decision: str) -> Dict[str, Any]:
    # Return a partial state update with a new decision entry.
    entry = {"time": _now(), "agent": agent, "decision": decision}
    return {"decisions": state.get("decisions", []) + [entry]}

def log_error(state: AgentState, agent: str, error: str) -> Dict[str, Any]:
    # Return a partial state update with a new error entry.
    entry = {"time": _now(), "agent": agent, "error": error}
    return {"errors": state.get("errors", []) + [entry]}

def save_state_to_disk(state: AgentState, path: str):
    # Save the state to disk as a JSON file.
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, default=str)