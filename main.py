"""
main.py
"""

import argparse

from src.core.state import initialise_state, save_state_to_disk
from src.core.scope_guard import is_local_juice_shop
from src.core.graph import build_graph


def main():

    parser = argparse.ArgumentParser()
    parser.add_argument("--target", default="http://127.0.0.1:3000", help="Juice Shop URL")
    parser.add_argument("--juice-shop-path", default="./juice-shop-fork", help="Path to local Juice Shop clone")
    args = parser.parse_args()

    if not is_local_juice_shop(args.target):
        print(f"Error: target must be a local Juice Shop instance. Got: {args.target}")
        return 1

    # Print target and path to the terminal
    print(f"[MAIN] Target: {args.target}")
    # Print Juice Shop path to the terminal
    print(f"[MAIN] Juice Shop path: {args.juice_shop_path}")
    # Print graph build start to the terminal
    print("[MAIN] Building pipeline graph...")

    state = initialise_state(args.target, args.juice_shop_path)
    graph = build_graph()

    # Print graph built confirmation to the terminal
    print("[MAIN] Pipeline graph built. Starting execution...")
    # Print invocation start to the terminal
    print("[MAIN] Invoking full pipeline (scope_check → scanner → triage → remediator)")

    try:
        final_state = graph.invoke(state)
    except Exception as e:
        print(f"Pipeline failed: {e}")
        return 1

    # Print successful completion to the terminal
    print("[MAIN] Pipeline execution completed successfully.")
    save_state_to_disk(final_state, "output/state.json")
    print(f"Pipeline finished. Status: {final_state.get('status')}")
    print("Output written to output/state.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
