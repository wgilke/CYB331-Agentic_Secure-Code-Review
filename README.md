# Agentic Secure Code Review

This project runs a three-agent security review pipeline against a local OWASP
Juice Shop instance. The scanner selects and runs security tools, triage reviews
structured findings, and the remediator attempts to patch eligible findings.

## Documentation

- [Scanner agent](docs/scanner.md)
- [Triage agent](docs/triage.md)
- [Remediator agent](docs/remediator.md)
- [Pipeline output](docs/output.md)
- [Scanning tools and Groq calls](docs/tools.md)

The scanner stores raw tool reports. Triage accepts structured reports with
`type`, `url`, and `tool` fields and records other reports for manual review.