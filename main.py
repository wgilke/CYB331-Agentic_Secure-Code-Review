"""
main.py
"""

import argparse
import os

from src.core.state import initialise_state, save_state_to_disk
from src.core.scope_guard import is_local_juice_shop
from src.core.graph import build_graph


def vprint(msg: str):
    if os.getenv("VERBOSE") == "1":
        print(msg)


def main():

    parser = argparse.ArgumentParser()
    parser.add_argument("--target", default="http://127.0.0.1:3000", help="Juice Shop URL")
    parser.add_argument("--juice-shop-path", default="./juice-shop-fork", help="Path to local Juice Shop clone")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose pipeline output")
    args = parser.parse_args()

    if args.verbose:
        os.environ["VERBOSE"] = "1"

    if not is_local_juice_shop(args.target):
        print(f"Error: target must be a local Juice Shop instance. Got: {args.target}")
        return 1

    vprint(f"[MAIN] Target: {args.target}")
    vprint(f"[MAIN] Juice Shop path: {args.juice_shop_path}")
    vprint("[MAIN] Building pipeline graph...")

    state = initialise_state(args.target, args.juice_shop_path)
    graph = build_graph()

    vprint("[MAIN] Pipeline graph built. Starting execution...")
    vprint("[MAIN] Invoking full pipeline (scope_check → scanner → triage → remediator)")

    try:
        final_state = graph.invoke(state)
    except Exception as e:
        print(f"Pipeline failed: {e}")
        return 1

    vprint("[MAIN] Pipeline execution completed successfully.")
    save_state_to_disk(final_state, "output/state.json")
    print(f"Pipeline finished. Status: {final_state.get('status')}")
    print("Output written to output/state.json")

    print("\n" + "=" * 50)
    print("REMEDIATION SUMMARY")
    print("=" * 50)
    remediations = final_state.get("remediations", [])
    vulnerabilities = final_state.get("vulnerabilities", [])
    for r in remediations:
        vuln_id = r.get("vuln_id")
        vuln = next((v for v in vulnerabilities if v.get("id") == vuln_id), {})
        cwe = vuln.get("cwe", "N/A")
        vtype = vuln.get("type", "Unknown")
        patch = (r.get("patch") or {}).get("explanation", r.get("evidence", "No patch applied"))
        print(f"{cwe} | {vtype}")
        print(f"  {patch[:140]}")
        print()
    print("=" * 50 + "\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
