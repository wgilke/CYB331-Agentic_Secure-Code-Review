# Remediator agent

The remediator selects high- and critical-severity findings, asks the LLM for
a source patch, and checks an applied patch by restarting and rescanning the
application. Its implementation is in
[`remediator.py`](../src/agents/remediator.py), and its prompt is in
[`remediator_system.txt`](../prompts/remediator_system.txt).

## Selecting findings

The agent reads `vulnerabilities`, `target_url`, and `juice_shop_path` from
shared state. It selects dictionary findings whose severity is
`high` or `critical`.

Selected findings must contain `tool`, `endpoint`, and `file_path`. Findings
missing any of these keys receive a `skipped` result.

## Creating and applying a patch

For each supported finding, the agent:

1. Resolves `file_path` inside `juice_shop_path` and rejects paths that resolve
   outside that directory.
2. Sends the full vulnerability object and source file to the LLM. The
   requested JSON response contains `file_path`, `before`, `after`, and
   `explanation`.
3. Checks that the response contains all four keys and that `before` appears
   exactly once in the original file. The code writes to the finding's
   resolved path.
4. Replaces the matching text once and records the patch in the remediation
   result.

## Restart and verification

The agent runs `npm run build:server`, followed by
`docker restart -t 1 juice-shop`, using the Juice Shop directory as the
working directory. It then probes the target URL until it responds or the
timeout expires.

The agent reruns the finding's tool against its endpoint. A failed scan fails
verification. Otherwise, it searches combined stdout and stderr for markers.

A successful scan without those markers produces `resolved`; a failed scan,
matching marker, or failed readiness probe produces `failed_verification`.
Exceptions produce `error`. Verification passes endpoint parameters directly
to the wrapper, so parameters unsupported by a wrapper can produce an error.

When a patch was applied but not resolved, the agent restores the original
file and attempts another build and restart. A resolved patch remains in the
source file.

## Output

The agent appends results to `remediations`. Each includes `vuln_id`, `status`,
`applied`, and `evidence`; an attempted patch also includes `before`, `after`,
and `explanation` under `patch`.

After processing, the agent sets the pipeline status to
`remediation_complete`, including when no findings qualified or some results
failed.
