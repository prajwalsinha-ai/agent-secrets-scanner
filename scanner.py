#!/usr/bin/env python3
"""Agent Secrets Scanner: flag leaked secrets in AI agent setups.

Scans skill files, MCP configs, .env files, prompts and code for
leaked API keys, tokens and passwords, plus over-broad permissions.
Usage: python scanner.py <path> [--json] [--exclude <dir> ...]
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
    ("S-010", "high", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("S-011", "high", r"\bsk_live_[0-9A-Za-z]{24,}\b"),
    ("S-012", "high", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    ("S-013", "high", r"\bSK[0-9a-fA-F]{32}\b"),
    ("S-014", "high", r"\bsk-ant-api03-[A-Za-z0-9_-]{40,}\b"),
    ("S-015", "high", r"\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}\b"),
    ("S-016", "high", r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    ("S-017", "high", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("S-018", "high", r"\bgho_[A-Za-z0-9]{36}\b"),
    ("S-019", "high", r"\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b"),
    ("S-020", "high", r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]{8,10}/B[A-Za-z0-9_]{8,10}/[A-Za-z0-9_]{24}"),
    ("S-021", "high", r"\bya29\.[A-Za-z0-9_-]{20,}\b"),
    ("S-022", "high", r"\bcf(?:k|ut|at)_[A-Za-z0-9]{40,}\b"),
    ("S-023", "high", r"\bhf_[A-Za-z0-9]{34}\b"),
    ("S-024", "high", r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
    ("S-025", "high", r"\bdop_v1_[a-f0-9]{64}\b"),
    ("S-026", "high", r"\bsq0atp-[A-Za-z0-9_-]{22}\b"),
    ("S-027", "high", r"\bgithub_pat_[A-Za-z0-9_]{82}\b"),
    ("S-028", "high", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b"),
    ("S-029", "high", r"\bgh[usr]_[A-Za-z0-9]{36}\b|\bghs_[0-9]+_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    ("S-030", "high", r"\blin_api_[A-Za-z0-9]{40}\b"),
    ("S-031", "high", r"(?i)(?:mailgun.{0,80}\bkey-[a-f0-9]{32}\b|\bkey-[a-f0-9]{32}\b.{0,80}mailgun|mailgun.{0,80}\b[a-f0-9]{32}-[a-f0-9]{8}-[a-f0-9]{8}\b|\b[a-f0-9]{32}-[a-f0-9]{8}-[a-f0-9]{8}\b.{0,80}mailgun)"),
    ("S-032", "high", r"\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}\b"),
    ("S-033", "high", r"\bPMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}\b"),
    ("S-034", "high", r"\bNRAK-[A-Za-z0-9]{27}\b"),
    ("S-035", "high", r"(?i)(?:datadog.{0,80}\b[a-f0-9]{32}\b|\b[a-f0-9]{32}\b.{0,80}datadog|\bdd[_-]?api[_-]?key\s*[:=]\s*['\"]?[a-f0-9]{32}\b)"),
    ("S-036", "high", r"\bglsa_[A-Za-z0-9]{32}_[a-fA-F0-9]{8}\b"),
    ("S-037", "high", r"\bsntryu_[a-fA-F0-9]{64}\b"),
    ("S-038", "high", r"\br8_[A-Za-z0-9]{37}\b"),
    ("S-039", "high", r"\bsbp_[a-z0-9_-]{40}\b"),
    ("S-040", "high", r"\bgsk_[A-Za-z0-9]{40,}\b"),
    ("S-041", "high", r"\bsk-or-v1-[a-f0-9]{64}\b"),
    ("S-042", "high", r"\bxai-[A-Za-z0-9]{40,}\b"),
    ("S-043", "high", r"\bpplx-[A-Za-z0-9]{48}\b"),
    ("S-044", "high", r"\btvly-[A-Za-z0-9-]{40,100}\b"),
    ("S-045", "high", r"\bfc-[a-f0-9]{32,48}\b"),
    ("S-046", "high", r"\blsv2_pt_[a-f0-9]{32}_[a-f0-9]{10}\b"),
    ("S-047", "high", r"\bpscale_tkn_[A-Za-z0-9_=-]{32,64}\b"),
    ("S-048", "high", r"\bvcp_[A-Za-z0-9]{24,}\b"),
    ("S-049", "high", r"\bGOCSPX-[A-Za-z0-9_-]{28}\b"),
    ("S-050", "high", r"\bdp\.(?:pt|sa|ct)\.[A-Za-z0-9]{40,44}\b|\bdp\.st\.(?:[a-z0-9_-]{2,35}\.)?[A-Za-z0-9]{40,44}\b"),
    ("S-051", "high", r"\bdckr_(?:pat|oat)_[A-Za-z0-9_-]{27,}\b"),
    ("S-052", "high", r"\bsk-lf-(?:[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}|[a-fA-F0-9]{32,})\b"),
    ("S-053", "high", r"\bpcsk_[A-Za-z0-9_-]{20,}\b|\bpckey_[A-Za-z0-9-]{2,}_[A-Za-z0-9_-]{20,}\b"),
    ("S-054", "high", r"\bsk_[a-f0-9]{48}\b"),
    ("S-055", "high", r"\btgp_v1_[A-Za-z0-9_-]{16,}\b"),
    ("S-056", "high", r"(?i)(?:(?:cohere|co_api_key).{0,80}\b[A-Za-z0-9]{40}\b|\b[A-Za-z0-9]{40}\b.{0,80}(?:cohere|co_api_key))"),
    ("S-057", "high", r"\bphx_[A-Za-z0-9]{20,}\b"),
    ("S-058", "high", r"\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b"),
    ("S-059", "high", r"\b(?:ntn_|secret_)[A-Za-z0-9]{30,}\b"),
    ("S-060", "high", r"\bfigd_[A-Za-z0-9_-]{20,}\b"),
    ("S-061", "high", r"\bhv[sb]\.(?:[A-Za-z0-9]{24}|[A-Za-z0-9_-]{91,})(?![A-Za-z0-9_-])"),
    ("S-062", "high", r"\bATATT3[A-Za-z0-9_=-]{50,400}(?![A-Za-z0-9_=-])"),
    ("S-063", "high", r"\bdapi[a-f0-9]{32}(?:-[0-9])?(?![A-Za-z0-9-])"),
    ("S-064", "high", r"\bjina_[A-Za-z0-9_-]{60}(?![A-Za-z0-9_-])"),
    ("S-065", "high", r"\bfo1_[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])|\bfm(?:1[ar]|2)_[A-Za-z0-9+/]{100,}={0,2}(?![A-Za-z0-9+/=])"),
    ("S-066", "high", r"https://(?:(?:canary|ptb)\.)?(?:discord\.com|discordapp\.com)/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}(?![A-Za-z0-9_-])"),
    ("S-067", "high", r"\btskey-(?:auth|api|client|webhook|scim)-[A-Za-z0-9_]{6,}-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"),
    ("S-068", "high", r"\brk_live_[A-Za-z0-9]{24,}\b"),
    ("S-069", "high", r"\bHRKU-AA[A-Za-z0-9_-]{58}(?![A-Za-z0-9_-])"),
    ("S-070", "high", r"\bcsk-[a-z0-9]{48}(?![a-z0-9])"),
    ("S-071", "high", r"\bfw_[A-Za-z0-9]{40}(?![A-Za-z0-9])"),
    ("S-072", "high", r"\bwk-[A-Za-z0-9]{16,}\.ws-[A-Za-z0-9]{16,}(?![A-Za-z0-9])"),
    ("S-073", "high", r"\bsk-(?:svcacct|admin)-[A-Za-z0-9_-]{40,}(?![A-Za-z0-9_-])"),
    ("S-074", "high", r"\bnfp_[A-Za-z0-9]{36}(?![A-Za-z0-9])"),
    ("S-075", "high", r"\bsk-ant-admin01-[A-Za-z0-9_-]{93}AA(?![A-Za-z0-9_-])"),
    ("S-076", "high", r"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58,}(?![QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L])"),
    ("S-077", "high", r"\bpul-[a-f0-9]{40}(?![A-Za-z0-9])"),
    ("S-078", "high", r"\bwhsec_[A-Za-z0-9]{32,}\b"),
    ("S-079", "high", r"\brubygems_[a-f0-9]{48}(?![A-Za-z0-9])"),
    ("S-080", "high", r"\bxapp-[0-9]-[A-Z0-9]{9,12}-[0-9]{10,15}-[a-f0-9]{64}(?![A-Za-z0-9])"),
    ("S-081", "high", r"\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9\-_=]{60,70}(?![A-Za-z0-9\-_=])"),
    ("S-082", "high", r"\bglrt-(?:[A-Za-z0-9_-]{20}(?![A-Za-z0-9_-])|t[0-9]_[A-Za-z0-9_-]{27,300}\.[a-z0-9]{2}\.[a-z0-9]{7,12}(?![A-Za-z0-9]))"),
    ("S-083", "high", r"\bops_eyJ[A-Za-z0-9+/_-]{250,}={0,3}(?![A-Za-z0-9+/_=-])"),
    ("S-084", "high", r"\bsgp_(?:(?:[a-fA-F0-9]{16}|local)_)?[a-fA-F0-9]{40}(?![A-Za-z0-9])"),
    ("S-085", "high", r"\bCCI(?:PAT|PRJ)_[A-Za-z0-9]{22}_[a-f0-9]{40}(?![A-Za-z0-9])"),
    ("S-086", "high", r"\bsb_secret_[A-Za-z0-9_-]{22}_[A-Za-z0-9_-]{8}(?![A-Za-z0-9_-])"),
    ("S-087", "high", r"\bbk(?:ua|tx|ct|ar|aa|aj|jat|pt|pat|ps|wi)_[A-Za-z0-9]{40,}(?![A-Za-z0-9])"),
    ("S-088", "high", r"\bpat-[a-z]{2}[0-9]-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(?![A-Za-z0-9-])"),
    ("S-089", "high", r"\bASIA[0-9A-Z]{16}(?![0-9A-Z])"),
    ("S-090", "high", r"\bsk_car_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ("S-091", "high", r"(?i)(?:deepgram.{0,80}\b[a-f0-9]{40}\b|\b[a-f0-9]{40}\b.{0,80}deepgram)"),
    ("S-092", "high", r"\brpa_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
    ("S-093", "high", r"(?i)(?:mistral.{0,80}\b[A-Za-z0-9]{32}\b|\b[A-Za-z0-9]{32}\b.{0,80}mistral)"),
    ("S-094", "high", r"\btr_(?:(?:dev|stg|prod)_(?:sk_)?(?:[A-Za-z0-9]{30}|[A-Za-z0-9]{24}|[A-Za-z0-9]{20})|pat_(?:[A-Za-z0-9]{42}|[A-Za-z0-9]{40}))(?![A-Za-z0-9])"),
    ("S-095", "high", r"(?i)(?:\b[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}:fx(?![a-z0-9])|deepl.{0,80}\b[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(?::fx)?(?![a-z0-9:-])|\b[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(?::fx)?.{0,80}deepl)"),
    ("S-096", "high", r"\bsq[upa]_[A-Za-z0-9=_-]{40}(?![A-Za-z0-9=_-])"),
    ("S-097", "high", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"),
    ("S-098", "high", r"\bbt-st-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ("S-099", "high", r"\bsk-ant-(?:oat01|ort01)-[A-Za-z0-9_-]{40,}(?![A-Za-z0-9_-])"),
    ("S-100", "high", r"\bpk_[0-9]{8}_[A-Z0-9]{32}(?![A-Z0-9])"),
    ("S-101", "high", r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp)://[^\s:/@'\"]*:(?!(?:password|changeme|example|placeholder|your[-_]?password|xxx+|\$\{[^}]+\}|<[^>]+>)(?:@|['\"\s]|$))[^\s/@'\"]{8,}@[^\s/'\"]+"),
    ("S-102", "high", r"\bnvapi-[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-])"),
    ("S-103", "high", r"\bBSA[A-Za-z0-9_-]{27}(?![A-Za-z0-9_-])"),
    ("S-104", "high", r"\bapi_org_[A-Za-z]{34}(?![A-Za-z0-9])"),
    ("S-105", "high", r"-{5}BEGIN (?:PGP PRIVATE KEY BLOCK|DSA PRIVATE KEY)-{5}"),
    ("S-106", "high", r"\bapify_api_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
    ("S-107", "high", r"\be2b_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
    ("S-108", "high", r"\bbb_live_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ("S-109", "high", r"\b(?:(?:ak|oak)_[A-Za-z0-9_-]{20}|uak_[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])"),
    ("S-110", "high", r"\bdtn_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ("S-111", "high", r"\bas-[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
    ("S-112", "high", r"(?i)\b(?:AccountKey|SharedAccessKey)\s*[:=]\s*['\"]?[A-Za-z0-9+/]{86}==(?![A-Za-z0-9+/=])"),
    ("S-113", "high", r"\bsq0csp-[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"),
    ("S-114", "high", r"\bsk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ("S-115", "high", r"\bCFPAT-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ("S-116", "high", r"\bsdk-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(?![A-Za-z0-9-])"),
    ("S-117", "high", r"\bpscale_(?:oauth|pw)_[A-Za-z0-9_.=-]{32,64}(?![A-Za-z0-9_.=-])"),
    ("S-118", "high", r"\bgb_(?:api_[A-Za-z0-9]{40}|(?:oauth_(?:a|r)tok|scim)_[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])"),
    ("S-119", "high", r"\bpdl_(?:live|sdbx)_apikey_[a-z0-9]{26}_[A-Za-z0-9]{22}_[A-Za-z0-9]{3}(?![A-Za-z0-9_])"),
    ("S-120", "high", r"\bsignkey-(?:[a-z][a-z0-9]*(?:-[a-z][a-z0-9]*)*-)?[a-f0-9]{32,}(?![A-Za-z0-9])"),
    ("S-121", "high", r"\bsntrys_[A-Za-z0-9+/=]{60,450}_[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/=])"),
    ("S-122", "high", r"\bpolar_(?:oat|at_[uo])_[A-Za-z0-9_-]{20,100}(?![A-Za-z0-9_-])"),
    ("S-123", "high", r"\brnd_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
    ("S-124", "high", r"\b(?:prod|dev|preview|project):[a-z0-9][a-z0-9-]*(?::[a-z0-9][a-z0-9-]*)?\|eyJ[A-Za-z0-9+/=_-]{20,}(?![A-Za-z0-9+/=_-])"),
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

def scan_path(p, exclude=()):
    p = Path(p)
    skip = SKIP_DIRS | set(exclude)
    out = []
    files = [p] if p.is_file() else [f for f in p.rglob("*") if f.is_file() and (f.suffix.lower() in TEXT_EXTS or f.name == ".env") and not (skip & set(f.parts))]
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
    args = sys.argv[1:]
    if not args:
        print("usage: python scanner.py <path> [--json] [--exclude <dir> ...]", file=sys.stderr)
        return 2
    excludes = set()
    i = 1
    while i < len(args):
        if args[i] == "--exclude" and i + 1 < len(args):
            excludes.add(args[i + 1])
            i += 2
        else:
            i += 1
    findings = scan_path(args[0], exclude=excludes)
    as_json = "--json" in args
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
