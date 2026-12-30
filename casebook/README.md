# Casebook

[![CI](https://github.com/LittleJeter/casebook/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/casebook/actions/workflows/ci.yml)

**A guided phishing, Sysmon process-tree, and DFIR case workbench for Security Analysts — it dissects raw RFC 5322 `.eml` messages, reconstructs parent-child endpoint execution trees with deterministic PowerShell de-obfuscation, scores C2 beacon jitter and DNS entropy, enriches IP ownership, and exports SHA-256 chain-of-custody post-mortems and STIX 2.1 bundles.**

During a phishing investigation, Tier 1 and Tier 2 analysts normally bounce across an email gateway, an EDR process tree, a Base64 decoder tab, a WHOIS lookup, and a ticket scratchpad — manually defanging URLs and hoping nothing live gets clicked. Casebook turns that workflow into a 4-step guided investigation desk (`1. Check the Email → 2. Computer Activity → 3. Network & Safe IOCs → 4. Respond & Sign Off`):

- **Dissects raw RFC 5322 `.eml` phishing lures.** Parses `Received:` hops, `SPF`/`DKIM`/`DMARC` alignment, `From` vs. `Reply-To`/`Return-Path` spoofing, homoglyph and Levenshtein lookalike domains (`acrne-corp.com` vs. `acme-corp.com`), deceptive HTML anchor `href` mismatches, and attachment SHA-256 digests + double-extension traps (`.pdf.lnk`, `.docm`).
- **Reconstructs Sysmon lineage & de-obfuscates scripts deterministically.** Links `ProcessGuid → ParentProcessGuid` trees (`OUTLOOK.EXE → WINWORD.EXE → cmd.exe → powershell.exe -enc ...`), strips CMD caret (`^`) and PowerShell backtick (`` ` ``) evasion, decodes `UTF-16LE` and `UTF-8` Base64 payloads, and maps LOLBins (`rundll32`, `mshta`, `certutil`, `schtasks`).
- **Scores C2 beaconing & DNS tunneling mathematically.** Computes outbound connection inter-arrival Coefficient of Variation ($CV = \sigma / \mu$) to spot low-jitter periodic beacons alongside DNS subdomain Shannon entropy ($H$ bits/char).
- **Enriches IP ownership (WHOIS/ASN/CIDR), hunts fleet blast radius & tracks `MTTD`/`MTTC`.** Resolves external IPs and SMTP hops to organization owner, ASN, RIR, geolocation, PTR, and plain-English takeaways; sweeps fleet mailboxes/endpoints for sibling hits; and provides an on-demand **Quick-Decode & Defang Scratchpad**.
- **Seals evidence in a SHA-256 Chain-of-Custody Locker & exports STIX 2.1.** Defangs every external indicator by default (`hxxps://`, `[.]`), generates prioritized Analyst Action Playbooks (with *"Common Analyst Mistake to Avoid"* callouts), enforces expiry dates on false-positive tuning rules, and exports **Markdown DFIR Post-Mortems** and **STIX 2.1 JSON bundles**.

> **Portfolio project.** Standalone FastAPI + React 19 + PostgreSQL/SQLite workbench (`37/37` `pytest` passing, `0` Ruff errors). **Source:** [github.com/LittleJeter/casebook](https://github.com/LittleJeter/casebook) — including [`SECURITY_AUDIT.md`](https://github.com/LittleJeter/casebook/blob/main/SECURITY_AUDIT.md). See also **[`SECURITY_AUDIT.md`](../SECURITY_AUDIT.md)** and **[Suite Architecture Overview](../cloud-soc-suite/)**.

---

## The interesting problem

A phishing & DFIR workbench handles hostile attacker strings by definition: deceptive HTML links, PowerShell cradles calling raw IP URLs, spoofed sender domains, and malformed `.eml` uploads. If the UI dumps raw walls of logs at once, analysts miss the signal; if it trusts strings or fabricates threat-intel attribution, it becomes dangerous itself.

| Invariant | How it's enforced |
|---|---|
| **No live attacker URLs in analyst copy paths** | Every external URL, domain, IPv4, and email address is RFC-defanged (`hxxps://`, `[.]`, `[@]`) across the UI, scratchpad, and Markdown post-mortem exports. |
| **Unindexed IPs never fake attribution** | Public IPs absent from the offline Passive-DNS / WHOIS catalog return `unattributed_unknown` (`Unindexed Public Allocation`), surfacing local behavioral evidence (e.g., low-jitter C2 $CV$) separately from attribution. |
| **Containment never auto-closes & FP tuning expires** | Host isolation, hash bans, and sender blocks record immutable response actions while keeping the case `open` until human sign-off; false-positive suppression rules reject missing or >90-day expiry windows. |
| **Tamper-evident SHA-256 evidence locker** | Each pinned artifact hashes canonical content linked to the prior locker entry; `/api/v1/cases/{slug}/verify-custody` catches out-of-band SQLite tampering. |
| **POSIX-escaped containment commands** | Synthesized CrowdStrike Falcon, Defender, Exchange, and Unbound DNS CLI snippets wrap every dynamic indicator in `shlex.quote()`. |

---

## Guided 4-Step Investigation Storyboard

![Casebook Daylight Storyboard: 4 seeded investigation cases (3 attacks + 1 benign vendor invoice), plain-English threat verdict banner, 4-step guided investigation flow, and Step 1 email authentication & homoglyph red-flag dissection](screenshots/casebook-01-guided-storyboard.png)

*(Casebook also includes an optional dark theme toggle while defaulting to high-contrast daylight cards with progressive `<details>` disclosures so analysts read plain-English findings before raw headers.)*

---

## How it fits together

```mermaid
flowchart LR
    EML["Raw RFC 5322 .eml\n(Headers · HTML · Attachments)"] --> MIME["Phishing & MIME Dissector\n(SPF/DKIM/DMARC · Homoglyphs)"]
    EDR["Sysmon / EDR JSON\n(EventID 1 · 3 · 10 · 11 · 13 · 22)"] --> TREE["Process-Lineage Tree &\nUTF-16LE / Caret / Backtick Decoder"]
    EDR --> NET["C2 Beacon Jitter (CV) &\nDNS Shannon Entropy"]
    MIME & TREE & NET --> INTEL["Defanged IOCs · IP WHOIS/ASN\nFleet Hunt · 10 YAML SOC Rules"]
    INTEL --> OUT["SHA-256 Evidence Locker\nDFIR Post-Mortem & STIX 2.1"]
```

---

## Verification & Post-Build Bug Caught by `pytest`

- **Detection-as-Code (`python -m app.detections.validate_rules`):** 10/10 YAML SOC rules (`CB-DET-001`..`CB-DET-010`) pass 23 positive and negative fixtures, and the seeded `benign_vendor_invoice` case triggers **0** false-positive alerts.
- **Parser Edge Case Caught in Testing:** During `pytest` verification of IP WHOIS enrichment, URLs pointing directly at an IPv4 literal (`https://198.51.100.42/checkin`) initially had `"198.51.100.42"` extracted by `urlparse().hostname` and classified as a `domain` instead of `ipv4`, skipping `lookup_ip_ownership()`. Adding `_is_ip_literal()` via `ipaddress.ip_address()` closed the enrichment gap (`37/37` `pytest` passing).

---

## What has not been exercised

- **Live EDR / email-gateway mutation:** Containment actions generate exact vendor CLI / REST artifacts and update local case state rather than isolating live production hosts.
- **Raw memory-image (`.dmp`) carving:** Endpoint forensics operates on structured Sysmon/EDR event streams rather than Volatility kernel memory dumps.
- **Live commercial TI / RIR polling:** IP WHOIS/ASN and IOC lookups query bundled offline CIDR/intel snapshots for deterministic, zero-key reproducibility.
