# Hourglass

[![CI](https://github.com/LittleJeter/hourglass/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/hourglass/actions/workflows/ci.yml)

**A Just-in-Time (JIT) cloud privilege broker and temporal SOC drift monitor — it issues dual-control time-boxed AWS access leases, reconciles CloudTrail API calls against lease windows and scopes, chains every lifecycle transition into a SHA-256 audit ledger, and invalidates lingering STS tokens when sessions run past expiry.**

Static IAM reviews tell you who *could* escalate, and SIEM rules alert on noisy IAM mutations — neither tells an analyst whether a `kms:Decrypt` or `rds:CreateDBSnapshot` call at `23:04 UTC` happened inside an approved 60-minute incident window or **23 minutes after that window closed** on a cached STS credential. Hourglass governs and audits the time dimension of cloud privilege:

- **Brokers dual-control, scope-pinned JIT passes & SEV-1 break-glass overrides.** Engineers request `5m`–`4h` leases tied to an incident/change ticket (`INC-*` / `CHG-*`), explicit IAM action patterns, resource ARNs, and source CIDRs. Tier-0 roles block self-approval; `SEV-1` break-glass caps TTL at `15m`, injects anti-tampering `Deny` statements into the **`sts:AssumeRole` Session Policy JSON**, and queues a mandatory post-incident retro-audit.
- **Reconciles CloudTrail `eventTime` across 7 temporal states (with delivery-lag awareness).** Separates AWS `eventTime` from S3/EventBridge `ingested_at` delivery delay and grades calls into `COVERED_BY_LEASE`, `BOUNDARY_CLOCK_SKEW` (60-second post-expiry grace on unrevoked in-scope calls — logged, non-paging), `POST_EXPIRY_DRIFT`, `PRE_ACTIVATION_CALL`, `SCOPE_VIOLATION`, `CONTEXT_DRIFT` (IP/CIDR or MFA drift), or `UNAPPROVED_SHADOW_ADMIN`.
- **Slams lingering STS sessions shut.** Emergency revocation cuts off the lease and mints an exact **`AWSRevokeOlderSessions`** (`DateLessThan` `aws:TokenIssueTime`) inline IAM policy so pre-existing STS tokens fail immediately, while leaving triggered SOC breach alerts open for analyst disposition.
- **Maintains a SHA-256 hash-chained ledger & replay-protected `HMAC-SHA256` webhooks.** Every lease transition links to `prev_hash` (`GET /api/v1/audit/verify` pinpoints out-of-band SQLite tampering at the exact sequence number), and ChatOps/SOAR webhook payloads sign `v0:<timestamp>:<raw_body>` with a 300-second replay window.
- **Audits Zero-Standing-Privilege (ZSP) migration.** Flags IAM roles that still allow standing human bypass around the broker and generates Before/After `AssumeRolePolicyDocument` JSON and Terraform HCL diffs.

> **Portfolio project.** Standalone FastAPI + React 19 + PostgreSQL/SQLite console (`35/35` `pytest` passing, `0` Ruff errors). **Source:** [github.com/LittleJeter/hourglass](https://github.com/LittleJeter/hourglass) — including [`SECURITY_AUDIT.md`](https://github.com/LittleJeter/hourglass/blob/main/SECURITY_AUDIT.md). See also **[`SECURITY_AUDIT.md`](../SECURITY_AUDIT.md)** and **[Suite Architecture Overview](../cloud-soc-suite/)**.

---

## The interesting problem

AWS STS temporary credentials remain cryptographically valid until their token TTL expires unless an explicit `aws:TokenIssueTime` revocation policy is attached — and CloudTrail events routinely arrive 5–15 minutes late via S3 delivery. A naive JIT monitor either pages on batch-delivery lag, ignores post-expiry token reuse, or lets a requester approve their own ticket by forging an approver email in the JSON body.

| Invariant | How it's enforced |
|---|---|
| **Dual control bound to server credentials** | `approve_lease` resolves the caller's role and identity from the server's API-key map (ignoring client-supplied `"approver"` JSON fields) and rejects `approver == requester`; outbound webhooks verify `HMAC-SHA256` via `hmac.compare_digest`. |
| **Event time vs. ingestion lag vs. clock skew** | Reconciliation compares AWS `eventTime` (never `ingested_at`) against `[activated_at, expires_at]` and grants a 60s `BOUNDARY_CLOCK_SKEW` window *only* when the lease was not revoked early and action/ARN/CIDR match. |
| **Missing MFA / CIDR context never fakes assurance** | CloudTrail records omitting `mfaAuthenticated` or source IP metadata are flagged `unverified_context` rather than assumed MFA-verified. |
| **Anti-forensic calls cannot be leased away** | `HG-DET-010` alerts on `cloudtrail:StopLogging`, `DeleteTrail`, and `guardduty:DeleteDetector` even inside an active administrative or break-glass window. |
| **Tamper-evident SHA-256 audit chain** | Direct database edits or row deletions break `SHA256(seq\|prev_hash\|lease_id\|...)` verification at the exact altered block. |

---

## Chronometer Bezel, Swimlane & Boarding-Pass Ledger

![Hourglass Live Vault: 300-degree radial chronometer bezel, temporal lease vs. CloudTrail swimlane catching mid-lease IP/CIDR drift and post-expiry STS calls, and perforated boarding-pass tickets awaiting dual-control co-sign](screenshots/hourglass-01-chronometer-vault.png)

---

## How it fits together

```mermaid
flowchart LR
    REQ["JIT Lease Requests\n(Role · TTL · Ticket · Action/ARN/CIDR)"] --> BROKER["Dual-Control Broker &\nSTS Session Policy Synthesizer"]
    CT["AWS CloudTrail Events\n(eventTime vs. ingested_at)"] --> RECON["7-State Temporal, Skew &\nScope Reconciler"]
    BROKER --> CHAIN["SHA-256 Hash-Chained Ledger\n& HMAC-SHA256 Webhooks"]
    BROKER & RECON --> DAC["10 YAML Temporal Rules\n(HG-DET-001..010 + Sigma)"]
    BROKER --> REVOKE["Emergency Kill-Switch &\nAWSRevokeOlderSessions"]
```

---

## Verification & AppSec Hardening

- **Detection-as-Code (`python -m app.detections.validate_rules`):** 10/10 YAML temporal rules (`HG-DET-001`..`HG-DET-010`) pass positive and negative fixtures plus Sigma export.
- **Test Suite (`35/35` `pytest` passing):** Covers all 7 reconciliation states, 60s clock-skew boundary math, dual-control spoof rejection, SHA-256 chain tamper detection, `HMAC-SHA256` webhook replay defense, production fail-fast secret checks, and negative AppSec abuse tests (`401`/`403`, `-1` duration `422` bounds, `shlex.quote`, `413`, `429`, `/.env` `404`).

---

## What has not been exercised

- **Live AWS STS / IAM Identity Center mutation:** Hourglass synthesizes exact `sts:AssumeRole` session policies and `AWSRevokeOlderSessions` JSON locally rather than mutating a live AWS account.
- **Multi-account `AssumeRole` hop attribution:** Lease reconciliation currently matches `(principal, role_arn)` within a single normalized account namespace.
- **Hardware WebAuthn step-up exchange:** Dual-control separation of duties is enforced via server-bound API-key principals rather than live FIDO2/OIDC browser redirects.
