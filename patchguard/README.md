# PatchGuard Pro

[![CI](https://github.com/LittleJeter/PatchGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/PatchGuard/actions/workflows/ci.yml)

**A desktop vulnerability scanner written for people who don't know what a CVE is — it inventories
the software actually installed on a machine, checks each app against NIST NVD and CISA's
actively-exploited catalog, explains the risk in plain English, and patches it in one click.**

Vulnerability scanners are built for security teams. They assume you know that CVSS 9.8 is worse
than 7.2, that "actively exploited" means drop everything, and that a CPE range is a thing. The
people running six-month-old Chrome installs are not those people. PatchGuard is the same pipeline
aimed at a consumer:

- **Reads the machine, not a questionnaire.** Windows registry across three hive paths, macOS
  `/Applications` plus Homebrew casks, Linux dpkg — no manual entry. Written, compiled and
  unit-tested; not yet exercised against a real install.
- **Checks against live sources.** NIST NVD for CVEs and CVSS, and the CISA Known Exploited
  Vulnerabilities catalog for what attackers are using *right now*.
- **Filters down to what actually applies.** Each CVE's CPE version ranges are compared against the
  installed version, and its CPE product against the app, so a patched Chrome stops being reported
  vulnerable to CVEs from 2009. An earlier pass of the product filter was too loose on single-token
  names (`zoom`), and [the write-up below shows how the screenshots exposed it and how it was tightened](#the-filter-above-was-not-tight-enough-and-these-two-screenshots-proved-it).
- **Explains it in plain English.** An optional Gemini (`gemini-2.5-flash`) or Claude write-up turns a CVSS vector into
  "update this today, and here is what to avoid until you do" — routed through a Cloudflare Worker proxy so no API
  key ships in the binary, with a clearly badged deterministic local rule fallback when no proxy is configured.
- **Fixes it** — in principle. One-click `winget` / Homebrew updates, with the administrator case
  handled honestly rather than reported as a failure. Implemented and compiled; never run against
  a real package manager (see the note below).
- **Teaches.** A glossary for every term the app puts on screen, and a Stay Safe guide covering the
  scams that actually reach consumers — ClickFix, tech-support calls, fake optimisers.

It does **not** scan the OS itself, Microsoft Store apps, or browser extensions, and it cannot
patch an app it has no package mapping for — it says so on the row rather than showing a dead end.

> **Test / concept project.** Not production security tooling, not supported, and not something to
> point at a machine you care about. It is a prototype built around one question: *can a tool like
> this be trusted by someone who has no way to check its work?*
>
> **What has actually been exercised, and what hasn't.** The scanning, matching, filtering and
> interface logic is real and runs end to end — the screenshots below are live NIST NVD responses
> and the real CISA catalog flowing through the actual code. The parts that touch the operating
> system are **implemented and compile, but have never run in a packaged desktop build**: the
> Windows registry inventory, real `winget` / Homebrew invocation, the elevation flow, the tray
> icon and OS notifications. Until recently the Tauri app could not build at all — three schema
> and import defects sat in `main` — so none of that has ever executed. Patch results in the
> screenshots come from the development mock rather than a real package manager, and the Windows
> and Linux code paths have only ever been compiled by CI, not run.
>
> **Source:** [github.com/LittleJeter/PatchGuard](https://github.com/LittleJeter/PatchGuard) — including [`SECURITY_AUDIT.md`](https://github.com/LittleJeter/PatchGuard/blob/main/SECURITY_AUDIT.md).

---

## The interesting problem

A consumer security tool has no expert user to catch its mistakes. That makes both failure
directions expensive, and they are not symmetric: crying wolf gets the tool muted, and a missed
exposure is worse than having no tool at all — because the user believed they were covered.

The rule the whole UI is held to is that **an absence of data is never rendered as an assurance.**
Most of the engineering below is that rule applied to a specific place the tool could have quietly
lied:

| Claim it could make | What it does instead |
|---|---|
| "You're secure" — on a machine where nothing has been scanned | The risk dial reads **NOT SCANNED** with em-dashes, and the dashboard says it cannot tell you whether you are safe, "only that it doesn't know." |
| "0 vulnerabilities are actively exploited" — when CISA's catalog failed to load | The KEV counter shows **–**, the header badge goes amber **KEV unavailable**, and the status rail reads **DEGRADED**. Zero is a finding; unknown is not. |
| "This app is safe" — when NVD rate-limited the lookup | A throttled lookup **stores no result at all**. A missing scan is honest; a stored empty one renders identically to "clean". |
| "Chrome has 20 vulnerabilities" — from a keyword search | CVEs whose CPE ranges provably exclude the installed version are dropped and counted in a footer; ones NVD gave no version data for are kept and labelled **VER?**. Confirmed, unknown and excluded are three different states. |
| "You're on the latest version" | Update checks carry an explicit `configured` flag. A build with no release repository compiled in says **no release channel in this build** rather than reporting itself current. |
| "AI remediation: secure proxy" | The status row reflects *this build*. With no proxy token compiled in it reads **Not configured**, and AI is disabled rather than falling back to a token that would be public in the repo. |

---

## Same scan, two states

Both dashboards below are the same 10 apps and the same 17 findings from the same NVD data. The
only difference is whether CISA's catalog could be reached.

| Feeds healthy | CISA KEV unreachable |
|---|---|
| ![Dashboard with the CISA KEV catalog loaded: 1,685 entries, one exposure, status rail reading LIVE](screenshots/patchguard-01-dashboard.png) | ![The same scan with the KEV catalog unreachable: KEV counter shows a dash, header badge reads KEV unavailable, status rail reads DEGRADED](screenshots/patchguard-02-kev-degraded.png) |
| KEV **1,685** entries loaded, one of this machine's findings is on it. | KEV reads **–**, not 0. NVD is still green, because NVD still answered — the degradation is reported per-signal, not as one global "something's wrong". |

The severity tiles are identical across the pair — 2 critical, 6 high, 7 medium, 2 low, 17 total —
because the NVD findings are the same findings. In this historical capture, the risk dial was not:
**41** on the left, **37** on the right. KEV exposure is an input to the score, so when the catalog
could not be reached the score lost that term — a *lower* number on the degraded run that read as
an improvement when the tool actually knew less. **Post-capture fix:** `deriveRiskDial()` in
`src/hooks/useStorage.js` now renders **`–` (`KEV DEGRADED`)** whenever `!kevOk`, giving the risk
dial the exact same unavailable treatment as the KEV counter (verified by unit tests in
`src/lib/hardening.test.js`).

This is the bug that produced the rule. The KEV catalog was originally fetched from the webview,
and `cisa.gov` serves that feed **without an `Access-Control-Allow-Origin` header** — so a Tauri
webview, which enforces CORS exactly like a browser, was blocked every time. The `catch` returned
an empty set, every app compared clean against an empty catalog, and the dashboard showed a
reassuring green zero. Nothing errored.

The fix was two changes, because moving the fetch into Rust (where `reqwest` is not subject to
CORS) was not enough on its own — the failure *mode* had to change too. `fetchKEV()` now returns
`{ set, ok }`, and the UI renders the amber state above when `ok` is false.

**The bug was never the CORS block. It was the `catch` that turned an infrastructure failure into
a security assurance.**

![First-run dashboard: risk dial reads NOT SCANNED, counters show em-dashes, and a panel explains that nothing has been checked yet](screenshots/patchguard-03-first-run.png)

The same rule on first run. This dial used to read **SECURE · 0** in green before anything had been
looked at.

In the capture above, the rule was applied to the dial and to the two counters that carry a verdict —
**TOTAL CVES** and **KEV** both read `—` — while the six scan-dependent tiles across the top still
rendered coloured zeros (`CLEAN 0` in green) before anything had been checked. **Post-capture fix:**
`src/App.jsx` now renders `–` in neutral slate across `Critical`, `High`, `Medium`, `Low`, `At Risk`,
and `Clean` whenever `scanned === 0`, keeping numeric counts only on `Updates` and `Unscanned`
(which are genuinely known before a CVE scan runs).

*(**Updates waiting · 3** is genuinely knowable here: update availability comes from comparing
installed versions against the package manager, which is a different question from whether any
CVE applies, and it does not depend on the scan.)*

---

## Calibrated confidence

A naive keyword search reports a fully-patched app as vulnerable to a decade of fixed CVEs. Two
filters run before anything reaches the user, and a third state exists for when neither can answer.

![Applications tab with Zoom and Notepad++ expanded, showing per-CVE severity, CVSS bars, KEV badges, version verdicts and NVD links](screenshots/patchguard-04-applications.png)

Notepad++ 8.5.4 here shows six findings tagged **v8.5.4 AFFECTED**, two tagged **VER?**, and a
footer reading *"12 more CVEs hidden — fixed in your version or a different product."* Nothing is
silently dropped: the excluded ones are counted, and the ones NVD could not resolve are kept and
marked uncertain rather than cleared.

WinRAR, further down, carries a finding but no **Patch** button, because there is no package
mapping for it — so it shows **Update manually** with an explanation instead of an empty space.

![CVE Explorer: 17 findings filterable by severity, with the CISA KEV band pinned above the table](screenshots/patchguard-05-cve-explorer.png)

The CVE Explorer pins actively-exploited findings above everything else regardless of CVSS,
because "being used in attacks today" outranks a higher score that isn't.

### The filter above was not tight enough, and these two screenshots proved it

Read the Zoom rows in the historical capture above. `CVE-2004-0680` is a **Zoom X3 ADSL modem**. `CVE-2005-1079` is
**zOOm Media Gallery**, a PHP component. `CVE-2013-3259` and `-3260` are **INMATRIX Zoom Player** —
and those two were not merely listed, they were tagged **v5.16.2 AFFECTED**, asserting that the
installed Zoom client was vulnerable to a bug in an unrelated media player. Further down: a McAfee
CVE under WinRAR, and a Windows XP SP1 CVE under Python.

The cause was in the filter itself, not upstream of it. An app mapped to a set of CPE tokens, and a
`cpeMatch` was accepted when the app's tokens were a **subset** of that match's combined vendor +
product tokens. Zoom's token is `zoom`, so `zoom_x3_adsl_modem`, `zoom_media_gallery` and
`zoom_player` all contained it and all passed. Keeping these screenshots uncropped exposed the
most consequential defect in the project — and drove the fix: `CPE_PRODUCT_ALLOWLIST` in
`src/lib/cveMatch.js` now qualifies ambiguous single-token identifiers (`zoom`, `python`, `winrar`,
`git`) against exact CPE `product` names (`zoom`, `meetings`, `workplace`, etc.), rejecting
`inmatrix:zoom_player`, `zoom:zoom_x3_adsl_modem`, and `zoom_media_gallery` (locked down with
regression tests in `src/lib/hardening.test.js`).

---

## Explaining and fixing

| | |
|---|---|
| ![AI remediation modal for Notepad++ with a plain-English risk summary, a CISA KEV callout, and a numbered three-step fix](screenshots/patchguard-06-ai-analysis.png) **Plain English, on request.** No CVSS vectors, no jargon — what can happen, what to do now, and what to avoid until it's done. The Anthropic key never enters the binary: requests go through a Cloudflare Worker that pins the model, caps tokens and messages, refuses `system`/`tools`/`stream` overrides, applies its own system prompt server-side, and rate-limits per IP. | ![Patch All modal showing three apps updated and two reporting Needs admin, with a Retry 2 as admin action](screenshots/patchguard-07-patch-all.png) **Elevation, handled honestly.** Updating Chrome needs no admin rights; updating Notepad++ or Python does. The app runs unelevated, detects a permission-blocked update, and offers **Retry as admin** — one expected UAC prompt — instead of reporting a misleading "no update found". A declined prompt is reported as declined. *The statuses shown here come from the development mock, not from a real winget run.* |

---

## Remembering what it found

| | |
|---|---|
| ![Dashboard showing a banner reading "Showing your last saved scan" with the date and a Rescan action](screenshots/patchguard-08-restored-scan.png) **Restored, and labelled as restored.** Every scan is written to disk. Reopening the app restores it — and says so, with the date, because new vulnerabilities are published daily and a day-old verdict is not a current one. | ![Scan History with a risk-score trend chart across two runs, falling from 46 to 34](screenshots/patchguard-09-history.png) **One row per scan run.** Risk over time, and the runs behind it. The two rows here are a full scan and the automatic re-check that follows patching — 46 → 34, 16 CVEs → 13 — so the tool verifies its own fix rather than showing stale state. *Captured in a different session from the dashboards above, which is why it reads 9/10 apps and 16 CVEs against their 10/10 and 17.* |

---

## The rest of it

| | |
|---|---|
| ![Threat Intel tab describing the CISA KEV catalog, NIST NVD, the Claude proxy and winget/brew validation](screenshots/patchguard-10-threat-intel.png) **Where every number comes from** — including the ones a given build cannot back up. | ![Glossary tab explaining CVE, CVSS, KEV, NVD and administrator permissions in plain English](screenshots/patchguard-11-glossary.png) **A glossary for every term on screen,** with inline ⓘ tooltips at each term's first appearance. |
| ![Onboarding step two explaining Scan, Check and Fix in three cards](screenshots/patchguard-12-onboarding.png) **Five-step setup,** and the first scan starts when the user finishes it rather than while they are still reading. | ![Settings: scan frequency, auto-patch, optional NVD API key, notification toggles, update check and data controls](screenshots/patchguard-13-settings.png) **Only switches wired to real behaviour.** An email-digest and a launch-at-login toggle were removed rather than disabled — a security product offering a switch it never honours is worse than one that doesn't offer it. |

---

## Security engineering

The app shells out to package managers and opens URLs supplied by an external feed, so both paths
are treated as hostile input.

**No shell on any execution path.** `open_url` originally opened a CVE's reference page with
`cmd /C start "" <url>` on Windows. Rust passes arguments to `CreateProcess` as data, which is
safe — but `cmd.exe` then re-parses its own command line, and Rust only quotes an argument
containing whitespace. `&` doesn't trigger quoting, and `&` is both perfectly legal in a URL query
string and a command separator to cmd:

```
https://example.com/a?x=1&calc   →   cmd runs:   start "" https://example.com/a?x=1
                                                 calc
```

Those URLs come from NVD reference data. The fix removes the interpreter rather than trying to
escape for it: `rundll32 url.dll,FileProtocolHandler` takes the URL as a single `CreateProcess`
argument with no shell anywhere in the chain. `validate_url()` was tightened alongside it to the
RFC 3986 character set and to reject userinfo, since `https://www.microsoft.com@evil.example/`
shows one host and opens another.

*"The arguments are passed safely" is a claim about one layer. It stops being true the moment a
second parser gets to read the same string again.*

**Package identifiers.** A strict character allowlist runs before both the normal and the elevated
code path, and an identifier may not begin with `-` — otherwise a crafted name reaches winget or
brew as a *flag* rather than a package, which is the argument-level equivalent of shell injection.
A unit test asserts that every entry in the built-in package map passes its own validator, so a bad
table entry can never become a vector.

**The client holds no secrets.** No API key, and no fallback token — a build without one disables
AI rather than shipping a credential that is public in the repository. Credentials are only ever
sent to an HTTPS origin. The webview runs under a CSP with no `'unsafe-inline'` in `script-src`
(the build emits zero inline scripts), `object-src 'none'`, and an explicit connect-src allowlist.

**Data it doesn't collect.** Hostname and username were being read and the hostname rendered in the
title bar, where "Alex-MacBook-Pro" identifies the owner in every screenshot and support ticket.
Neither was used for anything; both were removed. Fonts are self-hosted, so the app makes no
third-party request at startup and the "no telemetry" claim is true offline.

---

## How it was verified

**38 frontend & Worker tests (Vitest) and 27 Rust tests (`cargo test`)**, weighted toward the claims
that would matter if they were wrong rather than toward coverage percentage:

- **The matching logic is tested by failure direction,** because the two directions have different
  costs: *false positives* (patched app still reported vulnerable, wrong product matched, `git`
  matching `gitlab`, `zoom` matching `inmatrix:zoom_player` or `zoom_x3_adsl_modem`) and *false
  negatives* (in-range CVE missed, nested CPE nodes skipped, a CVE cleared because NVD omitted
  version data).
- **The suite is mutation-tested.** Inverting the exclusive-bound comparison, switching product
  matching from whole-token to substring, and clearing unbounded CVEs each cause failures — 2, 1
  and 2 tests respectively — so the tests are known to be load-bearing.
- **The Rust validators & feed parsers are tested with attacks,** not examples: shell metacharacters,
  path traversal, flag-shaped package identifiers, URL header injection, non-ASCII hosts, userinfo,
  oversized (`> 10 MB`) CISA KEV payloads, and malformed `cveID` strings.
- **Worker AppSec & multi-provider routing are unit-tested.** Non-Tauri origins (`403`), bad
  `X-App-Token` (`401`), missing production KV (`503`), `> 32 KB` payloads (`413`), dotfile probes
  (`404`), client `system`/`tools`/prompt-injection attempts (`400`), and **Gemini `2.5 Flash` +
  Claude** upstream routing are all tested in `src/lib/hardening.test.js`.
- **Backward compatibility & persistence are tested.** `StoredCVE` persists `version_match`
  (`affected` vs `unknown`) across restarts while still loading legacy JSON snapshots cleanly, and a
  `settings.json` written before two fields were removed still loads and keeps the values that remain.
- **The UI was driven in a real browser** over the DevTools protocol — onboarding through all seven
  tabs, a full scan against live NVD and the real CISA catalog, the AI modal, and the patch queue —
  asserting zero uncaught exceptions and a clean console. Every screenshot on this page came out of
  that harness.

**What is not verified**, stated plainly because a security tool that overstates its own testing is
the exact failure this project is about:

- **No end-to-end run of the packaged desktop app.** The Rust backend compiles, links and passes its
  unit tests, but the assembled Tauri application has not been launched and pointed at a real
  machine. Registry inventory, real `winget` / Homebrew invocation, the UAC and Terminal elevation
  flows, the tray icon and OS notifications are unexercised at runtime.
- **Only the host target is compiled locally.** The `cfg(windows)` and `cfg(linux)` branches are
  checked by CI, not by running them.
- **The AI write-up shown is representative,** generated in the schema the app requests, rather than
  a captured response from the live proxy.
- **Curated CPE disambiguation covers ~55 consumer apps.** `CPE_PRODUCT_ALLOWLIST` disambiguates the
  shipped single-token collisions (`zoom`, `python`, `winrar`, `git`), while unmapped apps still fall
  back to general CPE version evaluation.

**Defects visible in the historical screenshots above that were subsequently fixed in code & tests:**

- **Single-token CPE product collisions (`zoom` matching `zoom_player` / `zoom_x3_adsl_modem`)** →
  fixed via `CPE_PRODUCT_ALLOWLIST` in `src/lib/cveMatch.js`.
- **First-run severity tiles rendering coloured zeros (`CLEAN 0`)** → fixed in `src/App.jsx` (`–`
  until at least one app is scanned).
- **Degraded KEV risk dial dropping numerically (`41 → 37`)** → fixed via `deriveRiskDial()` in
  `src/hooks/useStorage.js` (`–` / `KEV DEGRADED`).
- **Mid-word `.slice()` truncation in CVE Explorer** → replaced with CSS `WebkitLineClamp: 2` and
  `text-overflow: ellipsis` in `src/App.jsx`.

The mutation-tested matching suite above covers the *version* logic, which is why the defect that
survived is in the *product* logic. That is worth saying: the tests were weighted toward the
failure direction I had already thought about.

---

## Built with

Tauri 2 with a Rust backend and React 19 on Vite — no UI framework, the interface is hand-rolled.
Vitest for the frontend suite, `cargo test` for the Rust. The AI proxy is a Cloudflare Worker whose
defaults are the safe ones, so a bare `wrangler deploy` cannot ship the permissive configuration.
Windows and macOS.

<sub>**About these screenshots.** They are captures of the real interface running against real
data, not mockups — but they are taken in a browser harness where the Tauri bridge is mocked, not
from a packaged desktop build. What is genuine: every CVE, CVSS score, description and version
verdict comes from a live NIST NVD query, and KEV status is matched against the real CISA catalog
for the date shown (1,685 entries). What is not: the installed-app list is the built-in demo set
rather than a real machine, the patch results come from the development mock rather than winget,
and the AI write-up is a representative response in the schema the app requests.</sub>
