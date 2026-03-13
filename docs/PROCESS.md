# CVE Refactoring Process (Per-CVE Checklist)

Apply this process **to every CVE** in the repository (2019–2026). Do not skip steps or use placeholders.

---

## Phase 1 — Relevance

- [ ] **Classify**: RCE (unauthenticated), chain-to-RCE, or auth bypass/credential disclosure?
- [ ] **Remove** if none of the above (e.g. DoS-only, XSS-only, LPE-only, authenticated-only RCE with no chain).
- [ ] **Keep** only if high-impact and matches criteria.

---

## Phase 2 — Real Exploit in `exploit.py`

- [ ] **Locate** existing exploit logic in the CVE directory:
  - `CVE-*.py`, `poc.py`, `*.py` (other than placeholder `exploit.py`)
  - README / INTEL / docs describing HTTP requests or steps
- [ ] **Implement** the full exploitation flow in `exploit.py`:
  - No “see README” or “see other file” placeholders.
  - Real requests, real payloads, real parsing of responses.
- [ ] **Signature**: `main()` with CLI `python exploit.py <ip> <port> [command]`.
  - RCE: include `command` (and optional `--lhost`/`--lport` for reverse shell).
  - Auth bypass / file read: `command` optional or used as path/query.
- [ ] **Dependencies**: Prefer stdlib; add minimal deps (e.g. `requests`) only when necessary (e.g. unsanitized URL).

---

## Phase 3 — Code Quality

- [ ] Fix bugs and unstable logic.
- [ ] Simplify and make the code readable.
- [ ] Use consistent error handling and timeouts.

---

## Phase 4 — Logging

- [ ] Use only: `[INFO]`, `[SUCCESS]`, `[WARNING]`, `[ERROR]`.
- [ ] No ad-hoc prefixes or formats.

---

## Phase 5 — Malware Check

- [ ] Scan for: hidden callbacks, exfil to unknown domains, download-and-execute on the **operator** machine.
- [ ] If found: add entry to `malware_exploits.json` (CVE ID, location, explanation, reasoning). Do **not** remove silently.
- [ ] Do **not** flag benign references (vendor URLs, docs, target host).

---

## Phase 6 — INTEL.md

- [ ] **Vendor**, **Product**, **Affected versions**
- [ ] **Vulnerability type**, **Authentication** (required / none)
- [ ] **Recon**: Shodan, Censys, FOFA query examples
- [ ] **Device type**, deployment context, references (NVD, advisories)

---

## Phase 7 — Data JSON

- [ ] Rebuild `data/*.json` so each entry includes:
  - CVE ID, vendor, product, versions, vulnerability type, auth requirement
  - Exploit availability, language (Python 3), reliability
  - Shodan / Censys / FOFA queries, notes
- [ ] **Remove** entries for CVEs that were filtered out in Phase 1.

---

## Phase 8 — Relevance Today

- [ ] Consider: still deployed? Vendor replaced? Obsolete?
- [ ] Remove or keep with a short note if borderline.

---

## Phase 9 — Statistics

- [ ] After processing a year (or full scope): total analyzed, removed, kept, and main removal reasons.

---

## Reference

- **Exploit standard**: `docs/EXPLOIT_STANDARD.md`
- **Relevance criteria**: `docs/RELEVANCE_CRITERIA.md`
- **Data schema**: `docs/DATA_SCHEMA.md`
