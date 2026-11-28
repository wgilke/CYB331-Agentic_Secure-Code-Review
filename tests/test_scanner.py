"""
/tests/test_scanner.py
Runs the scanner agent independtly against a juice shop instance to test findings
"""
from src.core.state import initialise_state, save_state_to_disk
from src.agents.scanner import scanner_agent

state = initialise_state("http://127.0.0.1:3000", "./juice-shop-fork")
result = scanner_agent(state)

# Merge the partial result back into the original state
final_state = {**state, **result}

save_state_to_disk(final_state, "output/scanner_test.json")
print("Saved to output/scanner_test.json")
print("Status:", final_state.get("status"))
print("Findings:", len(final_state.get("scan_findings", [])))