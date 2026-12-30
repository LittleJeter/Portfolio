# Portfolio

Security tools built with coding agents. That is the thing they have in
common, and it is also the thing each one is designed to survive.

An agent will write a plausible detection query, a confident CVE verdict and a convincing
phishing lure without being able to tell you which of them is wrong. So the same pattern runs
through all of them, deliberately:

- **The deterministic core works with no model at all.** Otter Shell's hunt library, ATT&CK
  coverage map, Sigma round-trip and KEV scan; PatchGuard's inventory, CPE matching and patch
  path; Decoy's detections, funnel and audit chain; and the OCSF identity correlator, IAM
  attack-path solver, JIT lease reconciler, PowerShell de-obfuscator, and CISA SSVC / VEX
  decision tree across Turnstile, Faultline, Hourglass, Casebook, and Sieve. Where AI is optional
  and unconfigured, the tool says so instead of falling back to something weaker.
- **Model output is re-validated, never returned on trust — and AI-written code gets audited the
  same way.** Decoy generates behind a server-pinned training-only prompt and *rejects* a lure
  containing a live URL rather than defanging it; PatchGuard's API key never enters the binary,
  and requests go through a proxy that allowlists models and refuses `system` / `tools` overrides;
  and all eight repositories underwent a dedicated post-build abuse-case audit
  ([`SECURITY_AUDIT.md`](SECURITY_AUDIT.md)) backed by **291 publicly verifiable tests** across the
  seven open repositories (enforced in GitHub Actions CI on every push) plus **254 tests** in the
  private `Decoy` repository (**545 total**).
- **The tool never marks its own work validated, and missing data never lowers risk.** Otter
  Shell's validation ladder is a level the *user* sets; PatchGuard renders **NOT SCANNED** and
  **KEV unavailable** rather than a green zero; Decoy's authorization gate wants a named approver,
  not a checkbox; and Turnstile, Casebook, and Sieve hold unmapped IAM actors, unindexed IPs,
  `epss_unscored` CVEs, and unclassified shadow hosts at conservative floors rather than calling
  them clean.

The agents wrote most of the implementation, the test suites, and the security-audit passes over
their own output. What I decided is the list above — which invariants hold, which failure
direction each tool is allowed to have, and what each write-up is *not* allowed to claim. Every
write-up ends with what has not been exercised, because a portfolio about tools that don't
overstate themselves cannot overstate itself either.

> **About screenshots & telemetry provenance:** All interface captures are taken from the real
> running applications executing their deterministic correlation, graph, SSVC, and matching engines
> — **not** static UI mockups — but they run against shipped synthetic/offline telemetry fixtures
> (Turnstile, Faultline, Hourglass, Casebook, Sieve, Decoy) or a browser Tauri-mock harness paired
> with live NIST NVD / CISA KEV feeds (PatchGuard Pro, Otter Shell) rather than production customer
> infrastructure. Each write-up labels what is live, what is offline fixture data, and what OS or
> multi-tenant integration remains unexercised.

---

## Cloud & IAM Security

| Project | What it is |
|---|---|
| **[Turnstile](turnstile/)**<br/><sub>[source](https://github.com/LittleJeter/turnstile) · `34/34 pytest`</sub><br/>[![CI](https://github.com/LittleJeter/turnstile/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/turnstile/actions/workflows/ci.yml) | A cloud identity threat-detection (ITDR) console — normalizes Okta System Logs and AWS CloudTrail into OCSF, correlates multi-stage federated session takeovers across both sources, scores IAM blast radius via BFS (`Unknown` when unmapped, never `0`), compiles 10 YAML detections into Sigma/SQL/SPL, and logs reversible dry-run containment. |
| **[Faultline](faultline/)**<br/><sub>[source](https://github.com/LittleJeter/faultline) · `33/33 pytest`</sub><br/>[![CI](https://github.com/LittleJeter/faultline/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/faultline/actions/workflows/ci.yml) | An AWS IAM privilege-escalation solver, account entitlement reviewer, and purple-team detection lab — parses IAM exports and Terraform plans, solves 12 multi-hop escalation primitives, audits Expected vs. Excess vs. Guardrail-Clipped permissions with a live policy simulator, replays CloudTrail to expose silent blind spots, and proves least-privilege patches by re-running the solver in memory. |
| **[Hourglass](hourglass/)**<br/><sub>[source](https://github.com/LittleJeter/hourglass) · `35/35 pytest`</sub><br/>[![CI](https://github.com/LittleJeter/hourglass/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/hourglass/actions/workflows/ci.yml) | A Just-in-Time (JIT) cloud privilege broker and temporal SOC drift monitor — issues dual-control time-boxed AWS access leases (`sts:AssumeRole` session policies + SEV-1 break-glass retro-audits), reconciles CloudTrail `eventTime` vs. ingestion lag across 7 temporal states, slams lingering STS tokens shut via `AWSRevokeOlderSessions`, and links transitions in a SHA-256 hash-chained audit ledger. |

---

## SOC, Threat Hunting & DFIR

| Project | What it is |
|---|---|
| **[Otter Shell](otter-shell/)**<br/><sub>[source](https://github.com/LittleJeter/otter-shell) · `54 Vitest + 6 pytest`</sub><br/>[![CI](https://github.com/LittleJeter/otter-shell/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/otter-shell/actions/workflows/ci.yml) | A threat-hunt authoring and tracking console — drafts the hunt query for seven SIEM/EDR platforms at once, then tracks it through a lifecycle until someone has actually run it. Built so the tool cannot overstate itself: every query is labelled a starting point, validation is a level the user sets rather than the tool claims, and coverage is always reported alongside its gaps. |
| **[Casebook](casebook/)**<br/><sub>[source](https://github.com/LittleJeter/casebook) · `37/37 pytest`</sub><br/>[![CI](https://github.com/LittleJeter/casebook/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/casebook/actions/workflows/ci.yml) | A guided phishing, Sysmon process-tree, and DFIR case workbench for Security Analysts — dissects raw RFC 5322 `.eml` messages (`SPF/DKIM/DMARC`, homoglyphs, deceptive links), reconstructs parent-child execution trees with deterministic `UTF-16LE` PowerShell de-obfuscation, scores C2 beacon jitter ($CV$) and DNS Shannon entropy, enriches IP WHOIS/ASN ownership, and exports SHA-256 chain-of-custody post-mortems and STIX 2.1 bundles. |
| **[Decoy](decoy/)**<br/><sub>source private · `247 pytest + 7 core`</sub> | Security-awareness tooling for phishing simulations — writes the training lure, explains what gives it away, and turns it into deployable detections. Built so that misusing it takes deliberate effort: it cannot send, cannot receive a credential, and cannot emit a live URL. |

---

## Vulnerability Management & Application Security

| Project | What it is |
|---|---|
| **[Sieve](sieve/)**<br/><sub>[source](https://github.com/LittleJeter/sieve) · `27/27 pytest`</sub><br/>[![CI](https://github.com/LittleJeter/sieve/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/sieve/actions/workflows/ci.yml) | A vulnerability, CISA KEV, SSVC, and CycloneDX 1.5 VEX exposure console — normalizes and deduplicates Trivy, Grype, and Nessus scans (`1,240 → 7 Act Now`), joins offline CISA KEV and FIRST EPSS snapshots (`epss_unscored` and `unknown` shadow hosts fail closed), explains urgency via the 4-step CISA SSVC tree, groups upgrades by risk removed, simulates edge WAF virtual patches, tracks scan drift, and enforces dual-control expiring risk acceptance. |
| **[PatchGuard Pro](patchguard/)**<br/><sub>[source](https://github.com/LittleJeter/PatchGuard) · `38 Vitest + 27 Rust`</sub><br/>[![CI](https://github.com/LittleJeter/PatchGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/PatchGuard/actions/workflows/ci.yml) | A desktop vulnerability scanner aimed at people who don't know what a CVE is — inventories installed software, checks it against NIST NVD and CISA's actively-exploited catalog, explains the risk in plain English and patches it through winget or Homebrew. A prototype, built around one rule — because a consumer tool has no expert user to catch its mistakes: an absence of data is never rendered as an assurance. |
| **[Auditing My Own Vibe-Coded Apps](SECURITY_AUDIT.md)**<br/><sub>AppSec audit & `Before`/`After` fixes</sub> | A hands-on Application Security audit across all eight projects ([5-console Cloud/SOC suite overview](cloud-soc-suite/) plus Otter Shell, Decoy, and PatchGuard Pro) — testing and fixing spoofed `"approver"` JSON fields, proxy prompt-override & auth gaps, fallback brand-gate bypasses, `-1` duration bounds, POSIX `shlex.quote` CLI & CSV formula injection, `/.env` & `/.git` probes, streaming `413` upload caps, and `429`/CSP headers across **291 public CI tests** + **254 private `Decoy` tests** (**545 total**). |

---

Source availability, per project: seven of the eight source repositories (**Turnstile**,
**Faultline**, **Hourglass**, **Otter Shell**, **Casebook**, **Sieve**, and **PatchGuard Pro**) are
public and linked above. **Decoy**'s repository is kept private by design (since it authors
phishing-simulation training templates) — I'm happy to walk through it live.
