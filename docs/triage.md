# Triage agent

The triage agent validates and groups structured scanner reports, classifies
them, and asks the LLM to review summaries of their evidence. Its implementation
is in [`triage.py`](../src/agents/triage.py), with instructions in
[`triage_system.txt`](../prompts/triage_system.txt).

## Validating reports

Triage reads `scan_findings` from shared state. It returns without processing
when the incoming status is `failed`; when there are no findings, it records
that decision and returns an empty `vulnerabilities` list.

A report is accepted when it is a dictionary with non-empty string values for
`type`, `url`, and `tool`, and `success` is not explicitly `false`. Failed,
invalid, and unstructured reports are counted as requiring manual review.
Triage records the count in `decisions`.

## Grouping and classification

Triage groups accepted reports by vulnerability type, normalized URL, HTTP
method, and parameter. URL normalization makes the scheme and authority lowercase,
uses `/` for an empty path, and ignores the query and fragment. The method
defaults to `GET` and the parameter defaults to an empty string.

For each group, triage retains the first report's fields and adds
`duplicate_count`, a list of distinct `tools`, and `all_evidence` containing
distinct non-empty evidence values. It adds these classifications:

| Type | CWE | OWASP |
| --- | --- | --- |
| `SQL Injection` | `CWE-89` | `A03:2021 - Injection` |
| `XSS` | `CWE-79` | `A03:2021 - Injection` |
| `File Upload` | `CWE-434` | `Requires contextual review` |
| Other | `Unknown` | `Requires review` |


## LLM review and output

When structured findings exist, triage sends a JSON array containing each
finding's index, type, classification, duplicate count, evidence-presence
flag, and `independent_review: false`.

For each returned review with a valid integer index, triage copies the
reasoning to the corresponding finding, records the reasoning as a decision,
and sets `review_required` to `true` regardless of the model's value. Invalid
indices are ignored. If the LLM review fails, triage logs the error and retains
the findings.
