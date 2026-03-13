#!/usr/bin/env python3
"""
Classify each CVE directory as relevant or not per docs/RELEVANCE_CRITERIA.md.
Uses README, INTEL.md, and file content heuristics. Outputs JSON and summary stats.
Run from repository root.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Keywords that suggest relevance
RCE_KEYWORDS = [
    "rce", "remote code execution", "remote code execution", "command execution",
    "arbitrary code", "code execution", "pre-auth rce", "unauthenticated rce",
    "getshell", "get shell", "reverse shell", "webshell",
]
CHAIN_KEYWORDS = [
    "chain", "exploitation chain", "lfi", "path traversal", "ssrf",
    "file read", "arbitrary file read", "local file inclusion",
]
AUTH_KEYWORDS = [
    "auth bypass", "authentication bypass", "auth disclosure",
    "credential", "password", "session", "default credential",
    "unauthorized access", "unauthenticated access", "login bypass",
]

# Keywords that suggest exclusion
EXCLUDE_KEYWORDS = [
    "denial of service", "dos ", " DoS", "denial-of-service",
    "xss only", "csrf only", "information disclosure only",
    "local privilege escalation", "lpe only", "local only",
]


def read_text(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except Exception:
        return ""


def classify_cve(cve_dir: Path) -> dict:
    cve_id = cve_dir.name
    combined = ""
    for name in ("INTEL.md", "README.md", "readme.md", "readme.txt"):
        p = cve_dir / name
        if p.exists():
            combined += "\n" + read_text(p)
    for f in cve_dir.iterdir():
        if f.is_file() and f.suffix.lower() in (".py", ".go", ".sh", ".md", ".txt"):
            combined += "\n" + read_text(f)

    combined_lower = combined.lower()
    relevant = False
    category = ""
    reason = ""
    confidence = "low"

    for kw in EXCLUDE_KEYWORDS:
        if kw.lower() in combined_lower and "rce" not in combined_lower and "chain" not in combined_lower:
            return {
                "cve_id": cve_id,
                "relevant": False,
                "category": "excluded",
                "reason": f"Exclusion keyword: {kw}",
                "confidence": "medium",
            }

    for kw in RCE_KEYWORDS:
        if kw in combined_lower:
            relevant = True
            category = "rce"
            reason = f"RCE-related: {kw}"
            confidence = "high" if "pre-auth" in combined_lower or "unauthenticated" in combined_lower else "medium"
            break

    if not relevant:
        for kw in CHAIN_KEYWORDS:
            if kw in combined_lower:
                relevant = True
                category = "chain_to_rce"
                reason = f"Chain/LFI/traversal: {kw}"
                confidence = "medium"
                break

    if not relevant:
        for kw in AUTH_KEYWORDS:
            if kw in combined_lower:
                relevant = True
                category = "auth_bypass_or_disclosure"
                reason = f"Auth-related: {kw}"
                confidence = "medium"
                break

    if not relevant:
        reason = "No RCE, chain, or auth bypass/disclosure indicators in README/INTEL/code."
        category = "unknown"

    return {
        "cve_id": cve_id,
        "relevant": relevant,
        "category": category or "unknown",
        "reason": reason,
        "confidence": confidence,
    }


def main() -> None:
    out_path = REPO_ROOT / "relevance_results.json"
    years = [str(y) for y in range(2016, 2027)]
    results = []
    for year in years:
        year_dir = REPO_ROOT / year
        if not year_dir.is_dir():
            continue
        for cve_dir in sorted(year_dir.iterdir()):
            if not cve_dir.is_dir() or not re.match(r"CVE-\d{4}-\d+", cve_dir.name):
                continue
            results.append(classify_cve(cve_dir))

    total = len(results)
    kept = sum(1 for r in results if r["relevant"])
    removed = total - kept

    output = {
        "total_analyzed": total,
        "kept": kept,
        "removed": removed,
        "classifications": results,
    }
    out_path.write_text(json.dumps(output, indent=2) + "\n")

    print(f"[*] Total CVEs analyzed: {total}")
    print(f"[+] CVEs kept (relevant): {kept}")
    print(f"[-] CVEs removed: {removed}")
    print(f"[*] Results written to {out_path}")


if __name__ == "__main__":
    main()
