# CVE database pipeline scripts

Run from the **repository root** (`cvemapping/`).

## 1. Classify relevance (Phase 1)

```bash
python3 scripts/classify_relevance.py
```

- Scans all `YYYY/CVE-*` directories.
- Output: `relevance_results.json` (total analyzed, kept, removed, per-CVE classification).
- Uses README/INTEL/code heuristics; does not call NVD API.

## 2. Malware scan (Phase 2)

```bash
python3 scripts/malware_scan.py
```

- Scans exploit code for suspicious patterns (external URLs, downloads, base64 exec, etc.).
- Appends findings to `malware_exploits.json`. **Review this file**; many entries may be false positives (e.g. HTTP to target, or docs links).

## 3. Rebuild data JSON (Phase 4)

```bash
python3 scripts/rebuild_data_json.py
```

- Requires `relevance_results.json` (run step 1 first).
- Builds `data/cve_database.json` and `data/YYYY.json` from the filesystem.
- Only includes CVEs marked **relevant**. Fills vendor/product/recon from `INTEL.md` when present.
- **Overwrites** existing `data/*.json` with the new schema (see `docs/DATA_SCHEMA.md`).

## Order

1. `classify_relevance.py` → 2. `malware_scan.py` → 3. `rebuild_data_json.py`

Phase 3 (stats) is the same as the classifier output. Phase 5 (smart filtering) is not automated; apply manually or extend the classifier with NVD/obsolete-product data.

## 4. Process 2019 CVEs (relevance + INTEL + exploit)

```bash
python3 scripts/process_2019_cves.py          # Add INTEL.md + exploit.py where missing (no delete)
python3 scripts/process_2019_cves.py --remove # Also remove CVE dirs classified as not relevant
```

- Classifies each 2019 CVE from README/content; adds template INTEL.md and exploit.py for relevant ones.
- Use `--remove` to delete directories that do not meet relevance criteria (RCE, chain-to-RCE, auth bypass/disclosure).
