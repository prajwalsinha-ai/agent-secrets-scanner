#!/usr/bin/env python3
"""Agent Secrets Scanner: flag leaked secrets in AI agent setups.

Scans skill files, MCP configs, .env files, prompts and code for
leaked API keys, tokens and passwords, plus over-broad permissions.
Usage: python scanner.py <path> [--json]
Exit 0 = clean, 1 = findings, 2 = error.
"""
import json, re, sys
from pathlib import Path

RULES = [
    ("S-001", "high", r"AKIA[0-9A-Z]{16}"),
    ("S-002", "high", r"ghp_[A-Za-z0-9]{36}"),
    ("S-003", "high", r"sk-(proj-)?[A-Za-z0-9]{20,}"),
    ("S-004", "high", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("S-005", "medium", r"(?i)(api[_-]?key|secret|password|token)\s*=\s*.{8,}"),
    ("S-009", "high", r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])['\"]?"),
    ("S-006", "medium", r'"(allow|permissions)"\s*:\s*\[[^\]]*"\*"'),
    ("S-007", "medium", r"(?i)(api[_-]?key|passwd|secret)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
    ("S-008", "low", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
]

TEXT_EXTS = {".md", ".txt", ".py", ".js", ".ts", ".json", ".yml", ".yaml", ".env"}
SKIP_DIRS = {".git", "__pycache__", "node_modules"}

def scan_text(text, path=""):
    findings = []
    for i, line in enumerate(text.splitlines(), 1):
        for rule_id, sev, pat in RULES:
            m = re.search(pat, line)
            if m:
                findings.append({"rule": rule_id, "severity": sev, "file": path, "line": i, "match": m.group(0)[:80]})
    return findings

def scan_path(p):
    p = Path(p)
    out = []
    files = [p] if p.is_file() else [f for f in p.rglob("*") if f.is_file() and (f.suffix.lower() in TEXT_EXTS or f.name == ".env") and not (SKIP_DIRS & set(f.parts))]
    for f in files:
        try:
            out += scan_text(f.read_text(errors="ignore"), str(f))
        except OSError as e:
            print(f"skip {f}: {e}", file=sys.stderr)
    return out

def summarize(findings):
    total = len(findings)
    counts = {sev: sum(1 for f in findings if f["severity"] == sev)
              for sev in ("high", "medium", "low")}
    plural = "s" if total != 1 else ""
    return (f"Summary: {total} finding{plural} "
            f"({counts['high']} high, {counts['medium']} medium, {counts['low']} low)")

def main():
    if len(sys.argv) < 2:
        print("usage: python scanner.py <path> [--json]", file=sys.stderr)
        return 2
    findings = scan_path(sys.argv[1])
    as_json = "--json" in sys.argv
    if as_json:
        print(json.dumps(findings, indent=2))
    else:
        if not findings:
            print("clean: no leaked secrets found")
        for f in findings:
            print(f"{f['severity'].upper()} {f['rule']} {f['file']}:{f['line']}: {f['match']}")
        if findings:
            print(summarize(findings))
    return 1 if findings else 0

if __name__ == "__main__":
    raise SystemExit(main())
