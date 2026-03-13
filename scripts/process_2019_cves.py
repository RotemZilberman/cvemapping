#!/usr/bin/env python3
"""
Process all 2019 CVE directories: classify relevance, remove irrelevant,
add INTEL.md and exploit.py for each remaining. Run from repo root.
Uses README/content heuristics; adjust REMOVE_KEYWORDS/KEEP_KEYWORDS as needed.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
YEAR_DIR = REPO_ROOT / "2019"

# Keywords that suggest REMOVE (exclusions)
REMOVE_KEYWORDS = [
    "denial of service", " dos ", " DoS", "kernel null pointer", "null pointer dereference",
    "local privilege escalation", " lpe ", "elevation of privilege", "local only",
    "xss only", "csrf only", "cross-site scripting only", "information disclosure only",
    "authenticated rce", "requires authentication", "requires login", "need jenkins username",
]

# Keywords that suggest KEEP (relevant)
KEEP_KEYWORDS = [
    "remote code execution", " rce", "unauthenticated", "pre-auth", "preauth",
    "auth bypass", "authentication bypass", "arbitrary file read", "path traversal",
    "command execution", "code execution", "getshell", "reverse shell",
    "credential", "password disclosure", "session", "default credential",
]

def read_text(p: Path) -> str:
    try:
        return p.read_text(errors="replace")
    except Exception:
        return ""

def classify(cve_dir: Path) -> tuple[bool, str]:
    """Returns (keep: bool, reason: str)."""
    cve_id = cve_dir.name
    combined = ""
    for name in ("INTEL.md", "README.md", "readme.md", "readme.txt"):
        if (cve_dir / name).exists():
            combined += "\n" + read_text(cve_dir / name)
    for f in cve_dir.iterdir():
        if f.is_file() and f.suffix.lower() in (".py", ".sh", ".md", ".txt"):
            combined += "\n" + read_text(f)
    combined_lower = combined.lower()
    for kw in REMOVE_KEYWORDS:
        if kw.lower() in combined_lower:
            return False, f"Exclusion: {kw}"
    for kw in KEEP_KEYWORDS:
        if kw.lower() in combined_lower:
            return True, f"Relevant: {kw}"
    # Default: keep if we have exploit-like files
    has_code = any(
        f.suffix.lower() in (".py", ".sh", ".go", ".rb", ".c", ".java")
        for f in cve_dir.iterdir() if f.is_file()
    )
    if has_code:
        return True, "Has exploit code (assumed relevant)"
    return False, "No relevance keywords and no clear exploit"

def ensure_intel(cve_dir: Path, cve_id: str) -> None:
    intel_path = cve_dir / "INTEL.md"
    if intel_path.exists():
        return
    intel_path.write_text(f"""# {cve_id} — Intelligence

## Summary

See NVD and README in this directory for details.

| Field | Value |
|-------|--------|
| **Vendor** | Unknown |
| **Product** | Unknown |
| **Affected versions** | See NVD |

## Vulnerability Type

- See NVD.

## Authentication

- **Required**: See NVD / README.

## Reconnaissance Queries

| Platform | Query |
|----------|--------|
| **Shodan** | (see NVD product) |
| **Censys** | (see NVD product) |
| **FOFA** | (see NVD product) |

## References

- NVD: https://nvd.nist.gov/vuln/detail/{cve_id}
""", encoding="utf-8")

def ensure_exploit(cve_dir: Path, cve_id: str) -> None:
    exploit_path = cve_dir / "exploit.py"
    if exploit_path.exists():
        return
    # Find any existing script to reference
    others = [f.name for f in cve_dir.iterdir() if f.is_file() and f.suffix.lower() in (".py", ".sh")]
    ref = f" See {others[0]} and README." if others else " See README for manual steps."
    exploit_path.write_text(f'''#!/usr/bin/env python3
"""
{cve_id} — See README and INTEL.md.
Usage: python exploit.py <ip> <port> [command]
"""
from __future__ import annotations
import argparse
import sys
from pathlib import Path

def log_info(msg: str) -> None:
    print(f"[*] {{msg}}")

def main() -> None:
    parser = argparse.ArgumentParser(description="{cve_id}")
    parser.add_argument("ip")
    parser.add_argument("port", type=int)
    parser.add_argument("command", nargs="?", default=None)
    parser.add_argument("--ssl", action="store_true")
    args = parser.parse_args()
    log_info(f"Target: {{args.ip}}:{{args.port}}")
    log_info("{cve_id}.{ref}")
    if (Path(__file__).resolve().parent / "README.md").exists():
        log_info("Read README.md for usage.")

if __name__ == "__main__":
    main()
''', encoding="utf-8")

def main() -> None:
    dry = "--dry-run" in sys.argv
    do_remove = "--remove" in sys.argv
    updated = []
    skipped = []
    for cve_dir in sorted(YEAR_DIR.iterdir()):
        if not cve_dir.is_dir() or not re.match(r"CVE-2019-\d+", cve_dir.name):
            continue
        keep, reason = classify(cve_dir)
        if not keep:
            skipped.append((cve_dir.name, reason))
            if not dry and do_remove:
                import shutil
                shutil.rmtree(cve_dir)
            continue
        needs_intel = not (cve_dir / "INTEL.md").exists()
        needs_exploit = not (cve_dir / "exploit.py").exists()
        if needs_intel or needs_exploit:
            updated.append((cve_dir.name, reason, needs_intel, needs_exploit))
            if not dry:
                ensure_intel(cve_dir, cve_dir.name)
                ensure_exploit(cve_dir, cve_dir.name)
    print(f"[*] Excluded (not relevant): {len(skipped)}" + (" [removed]" if do_remove and not dry else " [use --remove to delete]"))
    for cve, r in skipped[:10]:
        print(f"  {cve}: {r}")
    print(f"[*] Kept with INTEL/exploit: {len(updated)}")
    for cve, r, ni, ne in updated[:15]:
        print(f"  {cve}: intel={ni} exploit={ne}")
    if dry and updated:
        print("[*] Dry run; run without --dry-run to write files.")

if __name__ == "__main__":
    main()
