"""
src/graph.py

Builds the LangGraph pipeline and validates the scope before running
"""

from typing import Any, Dict

from langgraph.graph import StateGraph, END

from src.core.state import AgentState, log_event, log_error
from src.core.scope_guard import enforce_scope, ScopeViolationError
from src.agents.scanner import scanner_agent
from src.agents.triage import triage_agent
from src.agents.remediator import remediator_agent


def run_scope_check(state: AgentState) -> Dict[str, Any]:
    """
    Validates that the target is a local Juice Shop instance
    """
    # Print scope check start to the terminal
    print("[SCOPE] Checking that target is a local Juice Shop instance...")
    try:
        enforce_scope(state["target_url"])
    except ScopeViolationError as e:
        # Print scope check failure to the terminal
        print(f"[SCOPE] Scope check FAILED: {e}")
        return {
            **log_error(state, "scope_check", str(e)),
            "status": "failed",
        }

    # Print scope check success to the terminal
    print(f"[SCOPE] Scope check passed for {state['target_url']}")
    return {
        **log_event(state, "scope_check", f"Scope validated for {state['target_url']}"),
        "status": "running",
    }


def build_graph():
    """
    Linear pipeline:
    scope_check → scanner → triage → remediator → END
    """
    workflow = StateGraph(AgentState)

    workflow.add_node("scope_check", run_scope_check)
    workflow.add_node("scanner", scanner_agent)
    workflow.add_node("triage", triage_agent)
    workflow.add_node("remediator", remediator_agent)

    workflow.set_entry_point("scope_check")

    workflow.add_edge("scope_check", "scanner")
    workflow.add_edge("scanner", "triage")
    workflow.add_edge("triage", "remediator")
    workflow.add_edge("remediator", END)

    compiled = workflow.compile()
    # Print graph compiled confirmation to the terminal
    print("[GRAPH] Pipeline graph compiled (scope_check → scanner → triage → remediator)")
    return compiled
