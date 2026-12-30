# Turnstile

[![CI](https://github.com/LittleJeter/turnstile/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/turnstile/actions/workflows/ci.yml)

**A cloud identity threat-detection console — it normalizes Okta System Logs and AWS CloudTrail into OCSF, correlates multi-stage federated session takeovers across both sources, maps IAM blast radius via BFS, and logs reversible dry-run containment onto each incident.**

Every federated cloud compromise crosses an identity boundary: an attacker phishes or push-bombs the human in Okta, mints a SAML or OIDC assertion, and lands inside an AWS STS role that holds the real permissions. Looking at Okta alone misses what the session touched; looking at CloudTrail alone misses how a valid federated token was obtained. Turnstile watches both sides of that crossing together:

- **Normalizes both sides to OCSF.** AWS CloudTrail (`Records[]`, JSON, NDJSON) and Okta System Logs map into OCSF classes `3001` (*Account Change*), `3002` (*Authentication*), and `6003` (*API Activity*).
- **Evaluates Detection-as-Code with CI fixtures.** Ten declarative YAML rules (`ITDR-001`..`ITDR-010`) covering single-event matches, sliding-window thresholds, cross-source `Okta → AWS STS` sequences, and Haversine geo-velocity — validated against paired positive/negative test fixtures and a zero-false-positive benign baseline.
- **Compiles starting-point SIEM queries.** Every YAML rule deterministically renders as **Sigma YAML**, **CloudTrail Lake SQL**, and **Splunk SPL** from the Rules inspector.
- **Scores IAM blast radius without inventing data.** Traverses `User → Okta Group → Assumable AWS Role → IAM Policy → Crown-Jewel Resource` via BFS — and labels unmapped actors **Unknown**, never `0`.
- **Contains and restores in dry-run mode.** Revoking Okta/STS sessions, attaching an IAM explicit-deny quarantine policy, or disabling static access keys mutates local graph state, prints POSIX-escaped AWS CLI / Okta REST commands, and can be reversed via **Lift Quarantine**.

> **Portfolio project.** Standalone FastAPI + React 19 + PostgreSQL/SQLite console (`34/34` `pytest` passing, `0` Ruff errors). **Source:** [github.com/LittleJeter/turnstile](https://github.com/LittleJeter/turnstile) — including [`SECURITY_AUDIT.md`](https://github.com/LittleJeter/turnstile/blob/main/SECURITY_AUDIT.md). See also the cross-suite **[Post-Build AppSec Audit (`SECURITY_AUDIT.md`)](../SECURITY_AUDIT.md)** and **[Suite Architecture Overview](../cloud-soc-suite/)**.

---

## The interesting problem

Cross-source identity tools fail in two opposite ways: either they stitch loosely related events into noisy "AI-correlated" stories nobody trusts, or they treat an identity absent from the local IAM cache as having zero blast radius.

Turnstile holds every correlation and exposure score to five explicit rules enforced in tests:

| Claim it could make | What it does instead |
|---|---|
| "Blast radius: 0 (Low)" — when an actor isn't in the IAM graph | `compute_blast_radius` returns `score: None, tier: "unknown"`. Missing inventory is reported as **Unknown**, never rendered as low risk. |
| "Full cloud coverage" | The Overview screen lists structural blind spots (S3 Data Events, Entra ID / GCP, container runtime) and dynamically appends any disabled YAML rule to **Visibility Blind Spots**. |
| "Incident resolved" — right after clicking Quarantine | Dry-run containment moves an incident to `contained` (`Lift Quarantine` returns it to `investigating`); only an analyst can close an incident as `resolved_tp` or `resolved_fp`. |
| "AI correlated this takeover" | OCSF normalization, sequence/threshold/Haversine evaluation, BFS graph traversal, and Sigma/SQL/SPL transpilation run in 100% deterministic Python with zero LLM calls. |
| Copyable CLI commands built with raw string interpolation | Actor emails and role names are stripped of control bytes and wrapped in POSIX `shlex.quote()` so attacker-controlled strings in CloudTrail cannot break out of quotes on an analyst's terminal. |

---

## Interface & Cross-Source Triage

![Turnstile overview: open correlated identity incidents across AWS CloudTrail and Okta, exposure scores, OCSF telemetry breakdown, and MITRE ATT&CK coverage](screenshots/turnstile-01-overview.png)

---

## How it fits together

```mermaid
flowchart LR
    CT["AWS CloudTrail\n(JSON / NDJSON)"] --> NORM["OCSF Normalizer\n(3001 / 3002 / 6003)"]
    OK["Okta System Logs\n(JSON / NDJSON)"] --> NORM
    NORM --> DET["10 YAML Detections\n(Match · Threshold · Sequence · Geo)"]
    DET --> GRAPH["IAM Exposure Graph\n(BFS · Unknown-Safe)"]
    GRAPH --> CORR["Cross-Source Incident\nCorrelator"]
    CORR --> DB[("PostgreSQL / SQLite")]
    SOAR["Dry-Run Containment\n& Lift Quarantine"] --> DB
    DET --> SIEM["Transpiler\n(Sigma · CloudTrail SQL · SPL)"]
```

---

## Verification & AppSec Hardening

- **Detection-as-Code (`python -m app.engine.validate_rules`):** All 10 YAML rules (`ITDR-001`..`ITDR-010`) pass schema checks and paired positive/negative telemetry fixtures.
- **Test Suite (`34/34` `pytest` passing):** Covers OCSF normalization, cross-source `Okta MFA Reset → AWS STS AssumeRole` sequence correlation, `Unknown` blast-radius handling, benign baseline (`0` false positives), and 15 negative AppSec abuse tests (`401`/`403` RBAC, `shlex.quote` CLI escaping, `413` streaming upload caps, `429` rate limits, `/.env` `404` guards, and production `/docs` disabling).

---

## What has not been exercised

- **Live SQS / EventBridge / Okta Event Hook polling:** Turnstile ingests real CloudTrail and Okta JSON/NDJSON files via upload and REST endpoints rather than polling a live AWS account or Okta tenant.
- **Full IAM JSON `Condition` evaluation:** The BFS exposure graph traverses role-to-policy-to-resource edges without evaluating `aws:SourceVpc`, permission boundaries, or AWS Organizations SCPs (which **Faultline** focuses on).
- **Live SOAR execution:** Containment playbooks intentionally emit copyable CLI/REST artifacts and mutate local state only.
