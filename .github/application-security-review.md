# Application Security Review

**Branch:** `cursor/application-security-review-1c73`  
**Commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`  
**Scanned:** 2026-05-31T18:32:57-07:00 (America/Los_Angeles)

## Findings

### High: Unauthenticated pull/push SSRF to arbitrary registry hosts

| Field | Detail |
|-------|--------|
| **Location** | `server/images.go` |
| **Attacker** | Any client that can reach the Ollama HTTP API |
| **Controlled input** | Model name with `http://` host and `insecure:true` on `POST /api/pull` or `/api/push` |
| **Attack path** | `pullModelManifest` issues server-side GET to URL parsed from model name without registry allowlist. |
| **Impact** | SSRF to internal services and cloud metadata. |
| **Remediation** | Restrict pull/push to configured registries; block private IP ranges and link-local addresses. |

### High: Network-exposed API has no server-side authentication

| Field | Detail |
|-------|--------|
| **Location** | `server/routes.go` |
| **Attacker** | Any host with network reachability to the listen address |
| **Controlled input** | Unauthenticated HTTP to `/api/*` and `/v1/*` |
| **Attack path** | `GenerateRoutes` registers handlers without auth middleware; `OLLAMA_AUTH` is client-only. |
| **Impact** | Remote inference abuse, model administration, resource exhaustion. |
| **Remediation** | Add optional server-side API key or mTLS; bind to loopback by default with explicit opt-in for LAN exposure. |

### High: DNS rebinding bypass of loopback Host guard via `.local`/`.internal` suffix

| Field | Detail |
|-------|--------|
| **Location** | `server/routes.go` |
| **Attacker** | Remote web attacker with DNS-rebound `.local`/`.internal` hostname |
| **Controlled input** | `Host` header on loopback-bound Ollama |
| **Attack path** | `allowedHost` permits `.local` and `.internal` suffixes, bypassing `allowedHostsMiddleware`. |
| **Impact** | Cross-origin drive-by against loopback-only deployments. |
| **Remediation** | Remove broad suffix allowlist; validate exact hostnames or use a fixed allowlist. |
