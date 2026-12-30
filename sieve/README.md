# Sieve

[![CI](https://github.com/LittleJeter/sieve/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/sieve/actions/workflows/ci.yml)

**A vulnerability, CISA KEV, SSVC, and CycloneDX VEX exposure console — it normalizes and deduplicates Trivy, Grype, and Nessus scans, joins offline CISA KEV and FIRST EPSS snapshots, explains what to fix first through the CISA SSVC decision tree, groups package upgrades by risk removed, simulates edge WAF virtual patches, and enforces dual-control expiring risk acceptance.**

Every vulnerability analyst gets asked the same question after a weekly scan: *"The scanner says we have 1,200 Criticals and Highs. Which ones do we actually fix this week, who owns them, and why?"* Sorting by CVSS alone floods engineering teams with unreachable base-image libraries while an actively exploited CVSS 7.5 sits unpatched on a VPN gateway. Sieve filters raw scanner volume down to an explainable action list:

- **Normalizes & deduplicates across scanners.** Parses **Trivy JSON**, **Grype JSON**, and **Tenable Nessus CSV** (via file dropzone or paste) into `(asset_id, cve_id, package, installed_version)` — collapsing `1,240` raw scanner rows into `612` unique findings while recording multi-scanner corroboration.
- **Grades urgency with CISA SSVC + plain-English trails.** Evaluates **Exploitation (CISA KEV / FIRST EPSS) → Exposure & Runtime Reachability → Automatable → Mission Impact** into **Act (7d)**, **Attend (30d)**, **Track\* (90d)**, or **Track (180d)**, explaining *why* in one plain sentence on every finding.
- **Groups CVEs into ranked Upgrade Actions & Owner-Team SLAs.** Collapses repetitive CVE rows into single package upgrades (*"Upgrade `log4j-core` 2.14.1 → 2.17.1 on 3 assets clears 14 findings, including 6 KEV"*), tracks per-team SLA backlogs (`Payments Core`, `Network & Perimeter`, etc.), and toggles between an **SLA Kanban Board** and a **Sortable CVE Table**.
- **Simulates What-If WAF Virtual Patches & Shadow-Host Classification.** Lets analysts inspect all 14 inventoried hosts, reclassify `unknown` shadow assets, or simulate adding/removing an edge WAF virtual patch (`CF-WAF-942190`) to watch `Act ↔ Attend` recalculate live.
- **Tracks scan-to-scan drift & exports CycloneDX 1.5 VEX.** Compares consecutive scans into **Regressed**, **New**, **Fixed**, and **Persisting**, enforces **dual-control expiring risk acceptance** (`1–180` days), validates **10 YAML prioritization policies** (`SV-POL-001`..`010`), and exports **CycloneDX 1.5 VEX (`code_not_reachable` / `protected_at_perimeter` / `exploitable`)**, **Jira CSV**, **Markdown**, and **JSON**.

> **Portfolio project.** Standalone FastAPI + React 19 + PostgreSQL/SQLite console (`27/27` `pytest` passing, `0` Ruff errors). **Source:** [github.com/LittleJeter/sieve](https://github.com/LittleJeter/sieve) — including [`SECURITY_AUDIT.md`](https://github.com/LittleJeter/sieve/blob/main/SECURITY_AUDIT.md). See also **[`SECURITY_AUDIT.md`](../SECURITY_AUDIT.md)** and **[Suite Architecture Overview](../cloud-soc-suite/)**.

---

## The interesting problem

A vulnerability prioritization tool that filters out 99% of scanner noise has a dangerous failure mode: if missing feed data or a convenience shortcut can hide a real exposure, "noise reduction" quietly turns into a blind spot. Sieve enforces five non-negotiable invariants in code and tests:

| Claim it could make | What it does instead |
|---|---|
| "EPSS: 0.0% (Low risk)" — on a newly published CVE with no EPSS entry yet | Missing EPSS rows are marked **`epss_unscored`** (`epss_score = None`) and held at a conservative PoC floor (`SV-POL-005`) — never coerced to `0%`. |
| "Internal asset" — when a host's network posture isn't in the CMDB | Assets with `exposure = "unknown"` fail closed to **`internet_facing`** (`SV-POL-006`) with an amber shadow-host warning until an analyst classifies them. |
| "Mitigated by WAF (0 findings)" | Verified compensating controls (`CF-WAF-942190` on Confluence `CVE-2023-22527`) **downgrade urgency one tier (`Act → Attend`) and never delete the finding**, citing the exact rule ID as evidence. |
| "Closed" — as soon as a Jira ticket is opened | Recording a Jira key (`SEC-1042`) annotates the upgrade card only; a finding transitions to **Fixed** in Scan Drift *only* when a subsequent scanner run stops reporting it. |
| Risk-accepting an active edge breach | `validate_exception_request` hard-blocks exceptions (`400`) on **CISA KEV findings on internet-facing assets**, requires `approver != requester` (bound to server API-key identity), and resurfaces findings automatically when their `1–180d` window expires. |

---

## 5-Stage Reduction Funnel, Owner-Team SLA Strip & EPSS × CVSS Scatter

![Sieve Triage Console: 5-step Reduction Funnel narrowing 1,240 scanner hits down to 7 Act Now items, Owner-Team SLA filter strip, 1-click SSVC triage contrast pills, EPSS vs. CVSS SVG scatter chart, and dual-control exception approval queue](screenshots/sieve-01-funnel-scatter-teams.png)

### 10 Declarative YAML Prioritization Policies (`SV-POL-001`..`SV-POL-010`)

![Sieve Policies view: declarative YAML prioritization rules mapped to MITRE ATT&CK and SSVC outcomes with live scan match counts and expandable Sigma YAML exports](screenshots/sieve-02-yaml-policies.png)

---

## How it fits together

```mermaid
flowchart LR
    SCAN["Scanner Output\n(Trivy · Grype · Nessus CSV)"] --> NORM["Normalizer &\nCross-Scanner Dedupe"]
    ASSET["Asset Inventory\n(Exposure · Runtime · WAF Controls)"] --> SSVC["CISA SSVC Decision Tree\n+ 10 YAML Policies"]
    INTEL["Offline Snapshots\n(CISA KEV · FIRST EPSS · CVSS)"] --> SSVC
    NORM --> SSVC
    SSVC --> FIX["Upgrade-Path Fix Grouper\n& SLA Drift Engine"]
    SSVC --> VEX["CycloneDX 1.5 VEX · Jira CSV\n& Dual-Control Exceptions"]
```

---

## Verification & Post-Build AppSec Catch

- **Policy-as-Code (`python -m app.engine.validate_policies`):** 10/10 YAML policies (`SV-POL-001`..`SV-POL-010`) pass schema validation, Sigma export, and paired positive/negative fixtures; `clean_baseline` produces `0` Act findings.
- **Post-Build AppSec Catch (`27/27` `pytest` passing):** Audited immediately after creation using a custom post-build AppSec workflow (`scan_appsec_smells.py` + `test_appsec_hardening.py`). In addition to verifying RBAC (`401`/`403`), dual-control spoof rejection, `shlex.quote` CLI escaping, CSV spreadsheet formula neutralization (`=`, `+`, `-`, `@`), `413` streaming upload caps, and `429` rate limits, `pytest` caught a subtle production route-shadowing bug where the SPA catch-all (`/{full_path:path}`) returned `200` (`index.html`) for `/docs` and `/openapi.json` even when FastAPI set `docs_url=None` in `SIEVE_ENV=production`. Guarding reserved prefixes in `serve_spa` fixed it cleanly.

---

## What has not been exercised

- **Scheduled live CISA KEV & FIRST EPSS sync:** `kev_snapshot.json` and `epss_snapshot.csv` are curated offline snapshots so tests and local evaluations are 100% deterministic offline; production use requires a daily scheduled feed refresh.
- **Live eBPF / profiler runtime package tracing:** Runtime-loaded vs. dormant package state (`code_not_reachable` in CycloneDX VEX) comes from the asset inventory manifest rather than a live kernel/JVM classloader agent.
- **Multi-tenant OIDC & Redis rate limiting:** Auth uses static `SIEVE_API_KEYS_JSON` principals and per-process memory rate limiting for single-command local setup.
