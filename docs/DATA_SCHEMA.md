# Data JSON Schema (Phase 4)

The rebuilt dataset uses a **single schema** for all CVE entries, whether stored in one file or split by year.

---

## Per-Entry Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `cve_id` | string | Yes | e.g. `CVE-2021-41773` |
| `vendor` | string | Yes | Affected vendor (e.g. Apache, Pulse Secure) |
| `product` | string | Yes | Product or device name |
| `affected_versions` | string or array | Yes | Version range or list (e.g. `"2.4.49–2.4.50"`) |
| `vulnerability_type` | string | Yes | e.g. Path Traversal, RCE, Auth Bypass |
| `exploit_availability` | string | Yes | `python3` (only supported) |
| `authentication_required` | string | Yes | `none` \| `required` \| `optional` |
| `shodan_query` | string | No | Shodan search query |
| `censys_query` | string | No | Censys search query |
| `fofa_query` | string | No | FOFA search query |
| `exploit_language` | string | Yes | `Python 3` |
| `exploit_reliability` | string | No | `high` \| `medium` \| `low` \| `unknown` |
| `notes` | string | No | Real-world usage, caveats, chain info |
| `relevance_category` | string | Yes | `rce` \| `chain_to_rce` \| `auth_bypass_or_disclosure` |
| `year` | number | Yes | CVE year (e.g. 2021) |

---

## File Layout

- **Option A**: Single file `data/cve_database.json` with structure:
  ```json
  {
    "generated_at": "ISO8601",
    "total_count": 1234,
    "cves": [ ... ]
  }
  ```
- **Option B**: Per-year files `data/2019.json`, `data/2020.json`, ... with the same per-entry schema and a top-level `year` and `cves` array.

The rebuild script (`scripts/rebuild_data_json.py`) should support both and use a config or flag to choose.

---

## Example Entry

```json
{
  "cve_id": "CVE-2021-41773",
  "vendor": "Apache",
  "product": "HTTP Server",
  "affected_versions": "2.4.49, 2.4.50",
  "vulnerability_type": "Path Traversal / RCE",
  "exploit_availability": "python3",
  "authentication_required": "none",
  "shodan_query": "http.component:apache 2.4.49",
  "censys_query": "services.http.response.html_title:*Apache*",
  "fofa_query": "server=\"Apache/2.4.49\"",
  "exploit_language": "Python 3",
  "exploit_reliability": "high",
  "notes": "LFI and RCE via path normalization. Widely exploited in the wild.",
  "relevance_category": "rce",
  "year": 2021
}
```

---

## Malware / Suspicious Exploits (`malware_exploits.json`)

Array of objects. Each entry:

| Field | Type | Description |
|-------|------|-------------|
| `cve_id` | string | CVE identifier |
| `description` | string | What suspicious behavior was found |
| `reason` | string | Why it is considered potentially malicious |

Do not remove these exploits silently; record them here for review.

---

## Generation Rules

- Entries are **only** for CVEs that remain after Phase 1 and Phase 5 (relevant and not obsolete).
- `vendor` / `product` / `affected_versions` can be filled from INTEL.md or NVD when available.
- Recon queries can be generated from INTEL.md or templates (product + version).
- `exploit_reliability` can be set from testing or left as `unknown` until validated.
