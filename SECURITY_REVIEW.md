# Application Security Review

**Commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`  
**Scan date:** 2026-06-10 (PST)

## Findings

### 1. [HIGH] Unauthenticated pull/push SSRF to arbitrary registry hosts

**Location:** `server/images.go`

| Field | Detail |
|-------|--------|
| Attacker | Any client that can reach the Ollama HTTP API |
| Controlled input | Model name with `http://` host and `insecure:true` on `POST /api/pull` or `/api/push` |
| Attack path | `pullModelManifest` issues server-side GET to URL parsed from model name without registry allowlist |
| Impact | SSRF to internal services and cloud metadata |

**Remediation:** Restrict pull/push to an allowlisted set of registry hosts; block private IP ranges.

---

### 2. [HIGH] Network-exposed API has no server-side authentication

**Location:** `server/routes.go`

| Field | Detail |
|-------|--------|
| Attacker | Any host with network reachability to the listen address |
| Controlled input | Unauthenticated HTTP to `/api/*` and `/v1/*` |
| Attack path | `GenerateRoutes` registers all handlers without auth middleware; `OLLAMA_AUTH` is client-only |
| Impact | Remote inference abuse, model admin operations, resource exhaustion |

**Remediation:** Enforce server-side authentication (API keys or mTLS) on all mutating and inference endpoints.

---

### 3. [HIGH] DNS rebinding bypass of loopback Host guard via .local/.internal suffix

**Location:** `server/routes.go`

| Field | Detail |
|-------|--------|
| Attacker | Remote web attacker with DNS-rebound `.local`/`.internal` hostname |
| Controlled input | `Host` header on loopback-bound Ollama |
| Attack path | `allowedHost` permits `.local` and `.internal` suffixes, bypassing `allowedHostsMiddleware` |
| Impact | Cross-origin drive-by against loopback-only deployments |

**Remediation:** Remove broad `.local`/`.internal` suffix allowlist; validate resolved addresses, not just host suffixes.
