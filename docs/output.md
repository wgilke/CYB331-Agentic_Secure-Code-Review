# Pipeline output

The pipeline uses shared state to carry results between agents. The state
schema and file writer are in [`state.py`](../src/core/state.py); the graph is
in [`graph.py`](../src/core/graph.py).

## How output is generated

[`main.py`](../main.py) creates an initial state and invokes the graph in
this order:

```text
scope check -> scanner -> triage -> remediator -> end
```

The graph uses unconditional edges. The scope check records its result, the
scanner appends raw tool reports, triage creates structured vulnerability
data from accepted reports, and the remediator appends patch and
verification results. The agents also update operational logs, decisions,
and errors.

The initial state contains a UUID `session_id`, a UTC `timestamp`, the target
URL and Juice Shop path, `status: "pending"`, and empty output lists.

## `output/state.json`

After the graph returns successfully, `main.py` writes the final state as
indented JSON to `output/state.json`. It creates the output directory if
needed and overwrites the file on each successful run.

| Field | Contents |
| --- | --- |
| `session_id`, `timestamp` | Run UUID and initialization time in UTC. |
| `target_url`, `juice_shop_path` | Target and local source directory passed to the pipeline. |
| `status` | Current stage status, such as `scan_complete` or `remediation_complete`. |
| `scan_findings` | Raw tool results and scanner-added metadata. |
| `vulnerabilities` | Structured findings accepted, grouped, and classified by triage. |
| `remediations` | Patch and verification results from the remediator. |
| `logs` | Entries with `time`, `agent`, and `message`. |
| `decisions` | Entries with `time`, `agent`, and `decision`.|
| `errors` | Entries with `time`, `agent`, and `error`. |
