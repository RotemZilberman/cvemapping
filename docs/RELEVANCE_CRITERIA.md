# Phase 1 — CVE Relevance Criteria

A CVE is **included** in the database only if it meets at least one of the following.

---

## 1. Unauthenticated Remote Code Execution (RCE)

- **Definition**: An attacker can execute arbitrary code on the target system **without** prior authentication (no valid username/password, session, or token).
- **Examples**: Pre-auth RCE in web server, VPN, or IoT service.
- **Include**: All pre-auth RCE with public exploit code and high severity (typically CVSS ≥ 7.0).

---

## 2. Part of an Exploitation Chain Leading to RCE

- **Definition**: The CVE alone may not be RCE but is a **necessary or common step** in a documented chain that results in RCE.
- **Examples**:
  - Authentication bypass that then allows exploiting a second CVE for RCE.
  - LFI or path traversal that leads to loading a malicious component and RCE.
  - SSRF that reaches an internal service and triggers RCE.
- **Include**: When reliable public documentation or exploit code demonstrates the chain (e.g. blog posts, advisories, exploit-db).

---

## 3. Authentication Bypass or Authentication Disclosure

- **Definition**:
  - **Bypass**: Access to protected functionality or data without valid credentials.
  - **Disclosure**: Leak of credentials, session tokens, or other material that grants authenticated access (e.g. reading `/etc/passwd` plus hashes, or VPN session/credential files).
- **Examples**: Default credentials, credential/session file read, auth bypass in admin panel.
- **Include**: High-impact auth issues that clearly enable unauthorized access; prefer CVSS ≥ 6.0 or equivalent impact.

---

## Explicit Exclusions (Remove)

- **Local only**: Local privilege escalation (LPE) or local DoS with no remote vector.
- **DoS only**: Remote denial-of-service with no code execution or auth impact.
- **Low-impact info disclosure**: Information leak that does not yield credentials, sessions, or direct path to RCE.
- **XSS / CSRF only**: Unless they are part of a documented RCE or auth chain.
- **Theoretical / no public exploit**: No public PoC or exploit and no clear path to high impact.
- **Very low severity**: CVSS < 5.0 unless it is a critical auth bypass or chain component.

---

## Severity Guidance

- **Prioritize**: Critical (9.0–10.0) and High (7.0–8.9) for RCE and auth-related issues.
- **Consider**: Medium (4.0–6.9) only for authentication bypass or disclosure, or when part of a known RCE chain.
- **Default exclude**: Low (0.1–3.9) unless explicitly justified (e.g. chain component).

---

## Classification Output

For each CVE, the classifier should output:

- **Relevant**: `true` or `false`
- **Category**: `rce` | `chain_to_rce` | `auth_bypass_or_disclosure`
- **Reason**: Short human-readable justification (e.g. "Pre-auth RCE in Apache 2.4.49 path normalization").
- **Confidence**: `high` | `medium` | `low` (based on NVD vs heuristics).

This is used by the pipeline to decide which CVE directories to keep and to populate the new data JSON.
