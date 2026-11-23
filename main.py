"""
main.py
"""

import argparse

from src.core.state import initialise_state, save_state_to_disk
from src.core.scope_guard import is_local_juice_shop
from src.core.graph import build_graph


def main():

    parser = argparse.ArgumentParser(description="CYB-331 Agentic Remediation Pipeline")
    parser.add_argument("--target", default="http://127.0.0.1:3000", help="Juice Shop URL")
    parser.add_argument("--juice-shop-path", default="./juice-shop-fork", help="Path to local Juice Shop clone")
    args = parser.parse_args()

    if not is_local_juice_shop(args.target):
        print(f"Error: target must be a local Juice Shop instance. Got: {args.target}")
        return 1

    state = initialise_state(args.target, args.juice_shop_path)
    graph = build_graph()

    try:
        final_state = graph.invoke(state)
    except Exception as e:
        print(f"Pipeline failed: {e}")
        return 1

    save_state_to_disk(final_state, "output/state.json")
    print(f"Pipeline finished. Status: {final_state.get('status')}")
    print("Output written to output/state.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())