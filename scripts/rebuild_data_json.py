#!/usr/bin/env python3
"""
Rebuild data JSON from filesystem using docs/DATA_SCHEMA.md.
Consumes relevance_results.json (from classify_relevance.py) to include only
relevant CVEs. Fills vendor/product/versions from INTEL.md when present.
Run from repository root.
"""
from __future__ import annotations

import json
import sys
import re
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"
RELEVANCE_PATH = REPO_ROOT / "relevance_results.json"


def read_text(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except Exception:
        return ""


def extract_intel(intel_path: Path) -> dict:
    text = read_text(intel_path)
    out = {
        "vendor": "",
        "product": "",
        "affected_versions": "",
        "vulnerability_type": "",
        "shodan_query": "",
        "censys_query": "",
        "fofa_query": "",
    }
    lines = text.splitlines()
    for i, line in enumerate(lines):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        # Markdown table: | **Vendor** | Apache |
        if "|" in s and "**" in s:
            parts = [p.strip() for p in s.split("|") if p.strip()]
            if len(parts) >= 2 and not re.match(r"^[-:\s]+$", parts[0]):
                key = parts[0].strip("*").strip().lower().replace(" ", "_")
                val = parts[1].strip().strip("`")
                if key in out:
                    out[key] = val
            continue
        # Key: value
        if ":" in s:
            key_part, _, val_part = s.partition(":")
            key = key_part.strip().strip("*").lower().replace(" ", "_")
            val = val_part.strip().strip("`\"'")
            if key in out:
                out[key] = val
            if "shodan" in key and "query" in key:
                out["shodan_query"] = val or out["shodan_query"]
            if "censys" in key:
                out["censys_query"] = val or out["censys_query"]
            if "fofa" in key:
                out["fofa_query"] = val or out["fofa_query"]
    for k in ("shodan_query", "censys_query", "fofa_query"):
        out[k] = (out.get(k) or "").replace("`", "").strip()
    # Recon table: | **Shodan** | `query` |
    for i, line in enumerate(lines):
        if "shodan" in line.lower() and "|" in line:
            parts = [p.strip().strip("`") for p in line.split("|") if p.strip()]
            if len(parts) >= 2 and parts[1]:
                out["shodan_query"] = out["shodan_query"] or parts[1]
        if "censys" in line.lower() and "|" in line:
            parts = [p.strip().strip("`") for p in line.split("|") if p.strip()]
            if len(parts) >= 2 and parts[1]:
                out["censys_query"] = out["censys_query"] or parts[1]
        if "fofa" in line.lower() and "|" in line:
            parts = [p.strip().strip("`") for p in line.split("|") if p.strip()]
            if len(parts) >= 2 and parts[1]:
                out["fofa_query"] = out["fofa_query"] or parts[1]
    return out


def year_from_cve_id(cve_id: str) -> int:
    m = re.search(r"CVE-(\d{4})-\d+", cve_id)
    return int(m.group(1)) if m else 0


def build_entry(cve_id: str, cve_dir: Path, classification: dict, intel: dict) -> dict:
    year = year_from_cve_id(cve_id)
    cat = classification.get("category") or "rce"
    if cat == "excluded" or cat == "unknown":
        cat = "rce"  # fallback for rebuild when we still include only relevant
    return {
        "cve_id": cve_id,
        "vendor": intel.get("vendor") or "Unknown",
        "product": intel.get("product") or "Unknown",
        "affected_versions": intel.get("affected_versions") or "",
        "vulnerability_type": intel.get("vulnerability_type") or "Unknown",
        "exploit_availability": "python3",
        "authentication_required": "none",
        "shodan_query": intel.get("shodan_query") or "",
        "censys_query": intel.get("censys_query") or "",
        "fofa_query": intel.get("fofa_query") or "",
        "exploit_language": "Python 3",
        "exploit_reliability": "unknown",
        "notes": "",
        "relevance_category": cat if cat in ("rce", "chain_to_rce", "auth_bypass_or_disclosure") else "rce",
        "year": year,
    }


def main() -> None:
    if not RELEVANCE_PATH.exists():
        print("[!] Run scripts/classify_relevance.py first to generate relevance_results.json", file=sys.stderr)
        sys.exit(1)

    data = json.loads(RELEVANCE_PATH.read_text())
    classifications = {r["cve_id"]: r for r in data.get("classifications", [])}
    relevant_ids = {r["cve_id"] for r in data.get("classifications", []) if r.get("relevant")}

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    years = [str(y) for y in range(2016, 2027)]
    all_entries = []
    by_year = {}

    for year in years:
        year_dir = REPO_ROOT / year
        if not year_dir.is_dir():
            continue
        for cve_dir in sorted(year_dir.iterdir()):
            if not cve_dir.is_dir():
                continue
            cve_id = cve_dir.name
            if not re.match(r"CVE-\d{4}-\d+", cve_id):
                continue
            if cve_id not in relevant_ids:
                continue
            classification = classifications.get(cve_id, {"category": "rce"})
            intel_path = cve_dir / "INTEL.md"
            intel = extract_intel(intel_path) if intel_path.exists() else {}
            entry = build_entry(cve_id, cve_dir, classification, intel)
            all_entries.append(entry)
            y = entry["year"]
            by_year.setdefault(y, []).append(entry)

    # Single file
    single = {
        "generated_at": datetime.now(tz=timezone.utc).isoformat(),
        "total_count": len(all_entries),
        "cves": all_entries,
    }
    (DATA_DIR / "cve_database.json").write_text(json.dumps(single, indent=2) + "\n")

    # Per-year files (new schema)
    for y, entries in sorted(by_year.items()):
        (DATA_DIR / f"{y}.json").write_text(
            json.dumps({"year": y, "cves": entries}, indent=2) + "\n"
        )

    print(f"[*] Rebuilt data: {len(all_entries)} CVEs")
    print(f"[*] Wrote data/cve_database.json and data/<year>.json")


if __name__ == "__main__":
    main()
