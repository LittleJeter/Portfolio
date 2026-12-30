# Faultline

[![CI](https://github.com/LittleJeter/faultline/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/faultline/actions/workflows/ci.yml)

**A cloud IAM privilege-escalation solver, account entitlement reviewer, and purple-team detection lab — it parses AWS IAM snapshots and Terraform plans, finds multi-hop paths to Admin, checks whether your CloudTrail detections would catch them, and proves least-privilege fixes by re-running the solver in memory.**

Preventive IAM scanners list over-permissive policies without telling you whether the SOC would notice if someone used them; SIEM rule packs ship detections without checking which privilege-escalation paths actually exist in your account. Faultline joins static IAM graph math with detection coverage and entitlement review:

- **Parses real cloud configuration exports.** Native `aws iam get-account-authorization-details` JSON and `terraform show -json` plans (including plan-time references resolved through `configuration` blocks).
- **Models effective permissions and guardrails.** Evaluates `Allow`, explicit `Deny` precedence, IAM `PermissionsBoundary` intersections, `NotAction`, ARN wildcards, and role trust policies — showing paths blocked by guardrails alongside exploitable ones.
- **Solves 12 multi-hop escalation primitives (`PE-001`..`PE-012`).** Enumerates 1- to 4-hop chains (`iam:PassRole` + Lambda/EC2/Glue/CloudFormation, `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `UpdateFunctionCode`, policy attachment, cross-user access keys, trust tampering, and `sts:AssumeRole` chaining).
- **Exposes Silent Blind Spots via CloudTrail replay.** Synthesizes Stratus-style CloudTrail events for every hop in an escalation chain, runs them through 10 YAML Detection-as-Code rules (`FL-DET-001`..`010`), and flags chains that are *both* exploitable in IAM *and* uncaught by telemetry rules.
- **Audits every principal against an intended role contract.** Compares **In-Contract (Expected)** vs. **Excess / Unapproved Additions** vs. **Clipped by Guardrail** permissions across 7 role archetypes, flags structural anomalies (inline policies on group-managed users, dormant `*:*` policy versions, 90+ day stale keys), and ships an interactive **"Can Principal X Do Y?"** policy simulator.
- **Proves patches instead of templating strings.** Clicking **Verify Patch** or **Verify Trim** applies the proposed IAM JSON / Terraform diff to a deep-copied snapshot in memory and re-runs the graph solver to prove the path disappears.

> **Portfolio project.** Standalone FastAPI + React 19 + PostgreSQL/SQLite workbench (`33/33` `pytest` passing, `0` Ruff errors). **Source:** [github.com/LittleJeter/faultline](https://github.com/LittleJeter/faultline) — including [`SECURITY_AUDIT.md`](https://github.com/LittleJeter/faultline/blob/main/SECURITY_AUDIT.md). See also **[`SECURITY_AUDIT.md`](../SECURITY_AUDIT.md)** and **[Suite Architecture Overview](../cloud-soc-suite/)**.

---

## The interesting problem

An IAM tool that treats conditional statements as unconditional cries wolf on every hardened role; one that treats conditional statements as safe misses real escalations; and a remediation generator that prints a JSON snippet without re-evaluating the graph can leave a second 3-hop path wide open.

| Claim it could make | What it does instead |
|---|---|
| "Exploitable" or "Safe" on an IAM `Condition` block | Statements gated by `Condition` predicates (`iam:PassedToService`, `aws:MultiFactorAuthPresent`) are kept and labelled **`conditional`** rather than guessed in either direction. |
| "Here is the least-privilege fix" (as unverified text) | `verify_patch_in_memory` mutates an ephemeral clone of the IAM `Snapshot` and re-executes `enumerate_paths` and contract drift checks to prove the path count drops. |
| "MFA enabled / keys fresh" on a static Terraform plan | Plans lacking credential-report telemetry set `telemetry_present=False` and surface an explicit telemetry boundary instead of reporting green hygiene checks. |
| "External managed policy ARN is harmless" | Unbundled AWS-managed or external policy ARNs grant nothing silently and are recorded in `snapshot.unresolved` so the operator sees every unmodeled edge. |

---

## Account Entitlement Review & Live Policy Simulator

![Faultline Account Review: 3-column Expected vs. Excess vs. Guardrail-Clipped entitlement comparison for intern.sandbox alongside the live "Can intern.sandbox Do X?" policy simulator showing PermissionsBoundary enforcement](screenshots/faultline-01-account-review.png)

### Least-Privilege Trim & Purple-Team Blind-Spot Playbook

![Faultline Recommended Actions: prioritized P1 inline-policy removal with in-memory Verify Trim button and P2 silent CloudTrail blind-spot warning on a 2-hop AssumeRole -> Modify Lambda chain](screenshots/faultline-02-recommended-actions.png)

---

## How it fits together

```mermaid
flowchart LR
    IAM["AWS IAM JSON\n(GetAccountAuthorizationDetails)"] --> PARSE["Snapshot Parser"]
    TF["Terraform Plan JSON\n(terraform show -json)"] --> PARSE
    PARSE --> EVAL["Effective IAM Evaluator\n(Allow · Deny · Boundaries · Conditions)"]
    EVAL --> GRAPH["12-Primitive Multi-Hop\nGraph Solver"]
    EVAL --> REVIEW["Account Entitlement Review\n(Expected · Excess · Clipped)"]
    GRAPH --> REPLAY["Stratus-Style CloudTrail\nReplay Synthesizer"]
    REPLAY --> DAC["10 YAML Detections\n(Silent Blind-Spot Diff)"]
    GRAPH & REVIEW --> PATCH["IAM Diff + Terraform HCL\n& In-Memory Solver Verifier"]
```

---

## Verification & AppSec Hardening

- **Detection-as-Code (`python -m app.detections.validate_rules`):** 10/10 YAML rules (`FL-DET-001`..`FL-DET-010`) verified against positive and negative CloudTrail fixtures.
- **Test Suite (`33/33` `pytest` passing):** Covers all 12 escalation primitives, explicit `Deny` and `PermissionsBoundary` clipping, Terraform plan parsing, in-memory patch proof, account contract drift, and negative AppSec abuse tests (`401`/`403` RBAC, `413` streaming upload caps, `429` rate limits, `/.env` `404`, and CSP headers).

---

## What has not been exercised

- **AWS Organizations SCPs & RCPs:** Account-level IAM exports do not carry parent OU Service Control Policies unless merged beforehand.
- **Resource-based policies outside IAM and Lambda:** S3 bucket policies, KMS key policies, and SQS/SNS resource policies are listed under **Unmodeled Boundaries** rather than merged into principal evaluation.
- **Simulated runtime `Condition` context:** Condition blocks are preserved and flagged `conditional` rather than evaluated against mock VPC/IP request contexts.
