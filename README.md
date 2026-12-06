# agent-secrets-scanner

Scan AI agent setups for leaked secrets and over-broad permissions.

Agent setups scatter secrets everywhere: skill files, MCP configs, `.env` files, prompts and code. One leaked API key in a committed file can be used by anyone who finds it. This tool finds those leaks before they ship.

## What it checks

| Rule | Severity | What it detects |
| --- | --- | --- |
| S-001 | high | AWS access key |
| S-002 | high | GitHub personal access token |
| S-003 | high | OpenAI API key |
| S-004 | high | Private key file header |
| S-005 | medium | Secret assigned in a config or `.env` file |
| S-006 | medium | Wildcard permission in an MCP config |
| S-007 | medium | Hardcoded secret in code |
| S-008 | low | Slack token |

Each finding has a rule id, a severity, a file and a line number.

## Use

```bash
python scanner.py .
python scanner.py skills/
python scanner.py .env --json
```

Exit code 0 means clean, 1 means findings were found.

## Example

`examples/leaky.env` is flagged, `examples/clean.env` is clean. Run:

```bash
python scanner.py examples/
```

## CI

`.github/workflows/test.yml` runs the tests on every push and pull request.
