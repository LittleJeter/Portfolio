# Cloud IAM & SOC Security Operations Suite

**Four standalone, containerized blue-team platforms covering Cloud Identity Threat Detection (ITDR), IAM Attack-Path & Entitlement Analysis, Just-in-Time (JIT) Privilege Governance, and Endpoint/Phishing DFIR Triage — followed by a full Application Security audit of the AI-assisted codebases.**

---

## Why This Project Exists (and How It Was Built)

AI coding assistants make it possible to ship a working full-stack application in a weekend—and just as easy to ship broken authorization, IDOR, spoofable request bodies, and unsafe file uploads in five minutes.

I built this suite in **two deliberate phases**:

1. **Phase 1 — Rapid AI-Assisted Prototyping (Blue-Team Domain Depth):** Built four domain-specific security consoles (`Turnstile`, `Faultline`, `Hourglass`, and `Casebook`) powered by **100% deterministic Python detection, graph, temporal, and forensic engines** (zero LLM calls inside security decision paths) backed by 40 declarative YAML Detection-as-Code rules.
2. **Phase 2 — Adversarial AppSec Audit ("Breaking My Own Vibe-Coded Apps"):** Treated all four prototypes as untrusted vendor software and audited every route, database model, file parser, Docker configuration, and reverse-proxy rule against real-world web & API attack vectors (IDOR, broken authentication/spoofable actors, negative/out-of-bounds business logic, CLI injection, dotfile/path traversal, upload DoS, and secret hygiene)—then implemented and regression-tested the fixes across **139 passing `pytest` tests**.
   - **Read the full vulnerability audit & remediation breakdown:** **[`SECURITY_AUDIT.md`](../SECURITY_AUDIT.md)**

---

## The Four Platforms at a Glance

| Platform | Security Domain | Core Problem Solved | Engine & Verification |
|---|---|---|---|
| **1. Turnstile** | Cloud ITDR & Cross-Source Correlation | Normalizes AWS CloudTrail + Okta System Logs into OCSF, correlates multi-stage identity takeovers (impossible travel, MFA fatigue, federated role backdoors), scores IAM blast radius via BFS, and generates SOAR containment commands. | FastAPI · React 19 · 10 YAML rules (`ITDR-001`..`010`) · **34/34 `pytest`** |
| **2. Faultline** | Cloud IAM Attack-Path Solver & Entitlement Review | Parses AWS IAM exports & Terraform plans, solves 12 multi-hop privilege escalation primitives (`PE-001`..`PE-012`), audits Expected vs. Excess vs. Guardrail-Clipped account permissions, runs purple-team CloudTrail replays, and proves least-privilege patches in memory. | FastAPI · React 19 · 10 YAML rules (`FL-DET-001`..`010`) · **33/33 `pytest`** |
| **3. Hourglass** | Just-in-Time (JIT) Cloud Access & Temporal Drift Monitor | Brokers dual-control time-boxed AWS access leases (`sts:AssumeRole` session policies + SEV-1 break-glass retro-audits), reconciles CloudTrail `eventTime` vs. delivery lag across 7 temporal states, invalidates lingering STS tokens via `AWSRevokeOlderSessions`, and chains events in a SHA-256 audit ledger. | FastAPI · React 19 · 10 YAML rules (`HG-DET-001`..`010`) · **35/35 `pytest`** |
| **4. Casebook** | Phishing, EDR Process-Tree & DFIR Case Workbench | Dissects raw RFC 5322 `.eml` lures (`SPF/DKIM/DMARC`, homoglyphs, anchor mismatches), reconstructs Sysmon parent-child process trees with deterministic `UTF-16LE` PowerShell/LOLBin de-obfuscation, scores C2 beacon jitter ($CV$) & DNS Shannon entropy, enriches IP WHOIS/ASN ownership, and exports STIX 2.1 bundles. | FastAPI · React 19 · 10 YAML rules (`CB-DET-001`..`010`) · **37/37 `pytest`** |

---

## Interface Snapshots (Four Distinct Visual Architectures)

### 1. Turnstile — Cloud ITDR & Cross-Source SOC Triage
![Turnstile Cloud ITDR Console](screenshots/turnstile.png)

### 2. Faultline — IAM Attack-Path Topology & 3-Column Entitlement Review
![Faultline Entitlement Ledger & Policy Simulator](screenshots/faultline.png)

### 3. Hourglass — Radial JIT Chronometer, Boarding-Pass Leases & SHA-256 Audit Chain
![Hourglass Chronometer & Boarding-Pass Ledger](screenshots/hourglass.png)

### 4. Casebook — Guided 4-Step Phishing, EDR Process-Tree & DFIR Storyboard
![Casebook Guided Security Analyst Storyboard](screenshots/casebook.png)

---

## Architecture Across the Suite

```mermaid
flowchart TB
    subgraph Apps["Four Isolated Blue-Team Workbenches"]
        T["Turnstile (:3000 / :8000)\nCloud ITDR & OCSF Correlation"]
        F["Faultline (:3010 / :8010)\nIAM Attack Paths & Account Review"]
        H["Hourglass (:3020 / :8020)\nJIT Leases & Temporal Drift"]
        C["Casebook (:3030 / :8030)\nPhishing, EDR & DFIR Triage"]
    end

    subgraph SharedPrinciples["Shared Engineering & Security Invariants"]
        D["Deterministic Core Engines\n(Zero LLM in Security Verdicts)"]
        Y["40 YAML Detection-as-Code Rules\n(MITRE ATT&CK + Positive/Negative CI Fixtures)"]
        I["Honest Telemetry Boundaries\n(Missing Logs Marked Unverified — Never Assumed Safe)"]
        A["AppSec Hardening & Audit Chains\n(RBAC · shlex.quote · CSP · SHA-256 Ledgers)"]
    end

    Apps --> SharedPrinciples
```

---

## Core Design Principles

- **No LLMs in detection or authorization math.** Whether solving an IAM privilege-escalation graph, decoding a `UTF-16LE` Base64 PowerShell stager, or checking if an AWS API call landed `+23m` past a JIT lease cutoff, every verdict is deterministic, reproducible, and unit-tested.
- **Missing telemetry never fakes assurance.** Unobserved IAM logs, omitted CloudTrail `mfaAuthenticated` fields, and unindexed threat-intel IPs explicitly surface as `unverified` or `unattributed_unknown` rather than defaulting to "clean."
- **Containment never auto-closes an incident.** Isolating a workstation or minting an `AWSRevokeOlderSessions` policy cuts off active exposure while keeping the SOC alert or DFIR case open until a human records final disposition.
- **Hardened against common AI-prototype failure modes.** Server-bound RBAC principal verification, POSIX `shlex.quote` CLI escaping, strict Pydantic numeric/length bounds, chunked upload size caps, dotfile/traversal `404` guards, sliding-window rate limiting, and `Content-Security-Policy` headers — full write-up in **[`SECURITY_AUDIT.md`](../SECURITY_AUDIT.md)**.

---

## What Has Not Been Exercised

- **Live cloud / EDR tenant mutation:** All four platforms synthesize exact AWS IAM/STS JSON, Terraform HCL, CrowdStrike/Defender/Okta CLI commands, and signed webhooks locally against SQLite/PostgreSQL rather than mutating live production cloud accounts.
- **External IdP OIDC / WebAuthn token exchange:** RBAC and anti-spoofing checks enforce server-bound API-key principal verification locally rather than integrating an external Okta/Entra OIDC login redirect.
