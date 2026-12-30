# Cloud IAM & SOC Security Operations Suite

**Five standalone, containerized blue-team platforms covering Cloud Identity Threat Detection (ITDR), IAM Attack-Path & Entitlement Analysis, Just-in-Time (JIT) Privilege Governance, Endpoint/Phishing DFIR Triage, and Vulnerability / CISA KEV / SSVC Exposure Management — paired with a post-build Application Security audit across every codebase.**

---

## Why This Suite Exists (and How It Was Built)

AI coding assistants make it possible to ship a working full-stack application in a weekend — and just as easy to ship broken authorization, spoofable request bodies, and unsafe file uploads in five minutes.

I built this suite in **two deliberate phases**:

1. **Phase 1 — Domain-Specific Blue-Team Workbenches:** Built five standalone security consoles (`Turnstile`, `Faultline`, `Hourglass`, `Casebook`, and `Sieve`) powered by **100% deterministic Python correlation, graph, temporal, forensic, and SSVC decision engines** (zero LLM calls inside security verdicts) backed by **50 declarative YAML Detection & Policy-as-Code rules** with positive and negative CI fixtures.
2. **Phase 2 — Adversarial Post-Build AppSec Audit ("Breaking My Own Vibe-Coded Apps"):** Treated the prototypes as untrusted vendor software and audited every route, schema, parser, CSV/CLI exporter, Dockerfile, and Nginx reverse-proxy rule against real-world web & API abuse cases — codifying the audit into a reusable post-build workflow and locking in every fix across **166 passing `pytest` tests**.
   - **Read the full vulnerability audit & `Before`/`After` code breakdown:** **[`SECURITY_AUDIT.md`](../SECURITY_AUDIT.md)**

---

## The Five Platforms at a Glance

| Platform | Security Domain | Core Problem Solved | Engine & Verification |
|---|---|---|---|
| **[1. Turnstile](../turnstile/)** · [source](https://github.com/LittleJeter/turnstile)<br/>[![CI](https://github.com/LittleJeter/turnstile/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/turnstile/actions/workflows/ci.yml) | Cloud ITDR & Cross-Source Correlation | Normalizes AWS CloudTrail + Okta System Logs into OCSF, correlates multi-stage identity takeovers (impossible travel, MFA fatigue, federated role backdoors), scores IAM blast radius via BFS, and generates SOAR containment commands. | FastAPI · React 19 · 10 YAML rules (`ITDR-001`..`010`) · **34/34 `pytest`** |
| **[2. Faultline](../faultline/)** · [source](https://github.com/LittleJeter/faultline)<br/>[![CI](https://github.com/LittleJeter/faultline/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/faultline/actions/workflows/ci.yml) | Cloud IAM Attack-Path Solver & Entitlement Review | Parses AWS IAM exports & Terraform plans, solves 12 multi-hop privilege escalation primitives (`PE-001`..`PE-012`), audits Expected vs. Excess vs. Guardrail-Clipped account permissions, runs purple-team CloudTrail replays, and proves least-privilege patches in memory. | FastAPI · React 19 · 10 YAML rules (`FL-DET-001`..`010`) · **33/33 `pytest`** |
| **[3. Hourglass](../hourglass/)** · [source](https://github.com/LittleJeter/hourglass)<br/>[![CI](https://github.com/LittleJeter/hourglass/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/hourglass/actions/workflows/ci.yml) | Just-in-Time (JIT) Cloud Access & Temporal Drift Monitor | Brokers dual-control time-boxed AWS access leases (`sts:AssumeRole` session policies + SEV-1 break-glass retro-audits), reconciles CloudTrail `eventTime` vs. delivery lag across 7 temporal states, invalidates lingering STS tokens via `AWSRevokeOlderSessions`, and chains events in a SHA-256 audit ledger. | FastAPI · React 19 · 10 YAML rules (`HG-DET-001`..`010`) · **35/35 `pytest`** |
| **[4. Casebook](../casebook/)** · [source](https://github.com/LittleJeter/casebook)<br/>[![CI](https://github.com/LittleJeter/casebook/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/casebook/actions/workflows/ci.yml) | Phishing, EDR Process-Tree & DFIR Case Workbench | Dissects raw RFC 5322 `.eml` lures (`SPF/DKIM/DMARC`, homoglyphs, anchor mismatches), reconstructs Sysmon parent-child process trees with deterministic `UTF-16LE` PowerShell/LOLBin de-obfuscation, scores C2 beacon jitter ($CV$) & DNS Shannon entropy, enriches IP WHOIS/ASN ownership, and exports STIX 2.1 bundles. | FastAPI · React 19 · 10 YAML rules (`CB-DET-001`..`010`) · **37/37 `pytest`** |
| **[5. Sieve](../sieve/)** · [source](https://github.com/LittleJeter/sieve)<br/>[![CI](https://github.com/LittleJeter/sieve/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/sieve/actions/workflows/ci.yml) | Vulnerability, CISA KEV, SSVC & CycloneDX VEX Console | Normalizes & deduplicates Trivy JSON, Grype JSON, and Nessus CSV scans (`1,240 → 7 Act Now`), joins offline CISA KEV + FIRST EPSS snapshots, explains urgency via the 4-step CISA SSVC decision tree, groups package upgrades by risk removed, simulates edge WAF virtual patches, tracks scan-to-scan drift, enforces dual-control expiring risk acceptance, and exports CycloneDX 1.5 VEX (`code_not_reachable`). | FastAPI · React 19 · 10 YAML policies (`SV-POL-001`..`010`) · **27/27 `pytest`** |

---

## Interface Snapshots (Five Distinct Visual Architectures)

Each tool was designed around the mental model of its specific analyst workflow rather than reusing a single dashboard template:

### 1. Turnstile — Cloud ITDR & Cross-Source SOC Triage
![Turnstile Cloud ITDR Console](screenshots/turnstile.png)

### 2. Faultline — IAM Attack-Path Topology & 3-Column Entitlement Review
![Faultline Entitlement Ledger & Policy Simulator](screenshots/faultline.png)

### 3. Hourglass — Radial JIT Chronometer, Boarding-Pass Leases & SHA-256 Audit Chain
![Hourglass Chronometer & Boarding-Pass Ledger](screenshots/hourglass.png)

### 4. Casebook — Guided 4-Step Phishing, EDR Process-Tree & DFIR Storyboard
![Casebook Guided Security Analyst Storyboard](screenshots/casebook.png)

### 5. Sieve — 5-Stage Reduction Funnel, Owner-Team SLA Strip, EPSS × CVSS Scatter & SSVC Kanban
![Sieve Vulnerability, KEV & SSVC Exposure Console](screenshots/sieve.png)

---

## Architecture Across the Suite

```mermaid
flowchart TB
    subgraph Apps["Five Isolated Blue-Team Workbenches"]
        T["Turnstile (:3000 / :8000)\nCloud ITDR & OCSF Correlation"]
        F["Faultline (:3010 / :8010)\nIAM Attack Paths & Account Review"]
        H["Hourglass (:3020 / :8020)\nJIT Leases & Temporal Drift"]
        C["Casebook (:3030 / :8030)\nPhishing, EDR & DFIR Triage"]
        S["Sieve (:3040 / :8040)\nCISA KEV, SSVC & CycloneDX VEX"]
    end

    subgraph SharedPrinciples["Shared Engineering & Security Invariants"]
        D["Deterministic Core Engines\n(Zero LLM in Security Verdicts)"]
        Y["50 YAML Detection & Policy-as-Code Rules\n(MITRE ATT&CK + Positive/Negative CI Fixtures)"]
        I["Fail-Closed Telemetry Boundaries\n(Unscored EPSS, Unknown Hosts & Unindexed IPs Never Assumed Safe)"]
        A["Post-Build AppSec Hardening\n(RBAC · Dual Control · shlex.quote · CSP · 166 pytest Tests)"]
    end

    Apps --> SharedPrinciples
```

---

## Core Design Principles

- **No LLMs in detection, scoring, or authorization math.** Whether solving an IAM privilege-escalation graph, decoding a `UTF-16LE` Base64 PowerShell stager, checking if an AWS API call landed `+23m` past a JIT lease cutoff, or grading a CVE through CISA SSVC, every verdict is deterministic, reproducible, and unit-tested.
- **Missing telemetry never fakes assurance.** Unobserved IAM logs, omitted CloudTrail `mfaAuthenticated` fields, unindexed threat-intel IPs (`unattributed_unknown`), missing EPSS scores (`epss_unscored`), and unclassified asset exposures (`unknown` → treated as `internet_facing`) explicitly hold conservative floors rather than defaulting to "clean."
- **Compensating controls and tickets never silently erase debt.** A WAF virtual patch (`CF-WAF-942190`) downgrades a vulnerability from `Act` to `Attend` while keeping it visible with the control cited; opening a Jira ticket or isolating an endpoint never closes a finding until a subsequent scan or human post-mortem verifies closure.
- **Hardened against common AI-prototype failure modes.** Server-bound RBAC principal verification, dual-control separation of duties, POSIX `shlex.quote` CLI escaping, CSV formula-injection neutralization, strict Pydantic numeric/regex bounds, chunked `64 KB` upload size caps (`413`), dotfile/traversal `404` guards, sliding-window rate limiting (`429`), and `Content-Security-Policy` headers — full write-up in **[`SECURITY_AUDIT.md`](../SECURITY_AUDIT.md)**.

---

## What Has Not Been Exercised

- **Live cloud / EDR / scanner feed mutation:** All five platforms operate against offline snapshots and uploaded/seeded telemetry (generating exact AWS IAM/STS JSON, Terraform HCL, CrowdStrike/Defender/Okta CLI commands, CycloneDX 1.5 VEX, and signed webhooks locally) rather than mutating live production cloud accounts or polling live CISA/FIRST feeds on a cron job.
- **External IdP OIDC / multi-tenant row isolation:** RBAC and anti-spoofing checks enforce server-bound API-key principal verification in single-tenant workspace mode rather than multi-tenant Okta/Entra OIDC session login with PostgreSQL row-level tenant scoping.
