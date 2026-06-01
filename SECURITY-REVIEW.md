# Application Security Review

**Branch:** `cursor/application-security-review-8f44`  
**Commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`  
**Reviewed:** 2026-06-01

## Findings

### [HIGH] Unauthenticated pull/push SSRF to arbitrary registry hosts

| Field | Detail |
|-------|--------|
| **Location** | `server/images.go` |
| **Attacker** | Any client that can reach the Ollama HTTP API |
| **Controlled input** | Model name with `http://` host and `insecure:true` on `POST /api/pull` or `/api/push` |
| **Attack path** | `pullModelManifest` issues server-side GET to URL parsed from model name without registry allowlist. |
| **Impact** | SSRF to internal services and cloud metadata. |
| **Remediation** | Allowlist registry hosts; block private IP ranges after DNS resolution. |

### [HIGH] Network-exposed API has no server-side authentication

| Field | Detail |
|-------|--------|
| **Location** | `server/routes.go` |
| **Attacker** | Any host with network reachability to the listen address |
| **Controlled input** | Unauthenticated HTTP to `/api/*` and `/v1/*` |
| **Attack path** | `GenerateRoutes` registers handlers without auth middleware; `OLLAMA_AUTH` is client-only. |
| **Impact** | Remote inference abuse, model administration, resource exhaustion. |
| **Remediation** | Add server-side authentication for network-bound deployments. |

### [HIGH] DNS rebinding bypass of loopback Host guard via .local/.internal suffix

| Field | Detail |
|-------|--------|
| **Location** | `server/routes.go` |
| **Attacker** | Remote web attacker with DNS-rebound `.local`/`.internal` hostname |
| **Controlled input** | `Host` header on loopback-bound Ollama |
| **Attack path** | `allowedHost` permits `.local` and `.internal` suffixes, bypassing `allowedHostsMiddleware`. |
| **Impact** | Cross-origin drive-by attacks against loopback-only deployments. |
| **Remediation** | Restrict allowed Host values on loopback bindings to `localhost` and `127.0.0.1` only. |
