# Application Security Review Findings

**Repository:** ollama
**Commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`
**Branch:** `cursor/application-security-review-df00`
**Scan date:** 2026-06-03 (scheduled review)

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [High] Unauthenticated pull/push SSRF to arbitrary registry hosts

- **Location:** `server/images.go`
- **Attacker:** Any client that can reach the Ollama HTTP API
- **Controlled input:** Model name with `http://` host and `insecure:true` on POST `/api/pull` or `/api/push`
- **Attack path:** `pullModelManifest` issues server-side GET to URL parsed from model name without registry allowlist.
- **Impact:** SSRF to internal services and cloud metadata.
- **Remediation:** Allowlist registry hosts and block private IP ranges for pull/push fetches.

## 2. [High] Network-exposed API has no server-side authentication

- **Location:** `server/routes.go`
- **Attacker:** Any host with network reachability to the listen address
- **Controlled input:** Unauthenticated HTTP to `/api/*` and `/v1/*`
- **Attack path:** `GenerateRoutes` registers all handlers without auth middleware; `OLLAMA_AUTH` is client-only.
- **Impact:** Remote inference abuse, model admin operations, resource exhaustion.
- **Remediation:** Add server-side authentication and bind to localhost by default.

## 3. [High] DNS rebinding bypass of loopback Host guard via .local/.internal suffix

- **Location:** `server/routes.go`
- **Attacker:** Remote web attacker with DNS-rebound `.local`/`.internal` hostname
- **Controlled input:** `Host` header on loopback-bound Ollama
- **Attack path:** `allowedHost` permits `.local` and `.internal` suffixes, bypassing `allowedHostsMiddleware`.
- **Impact:** Cross-origin drive-by against loopback-only deployments.
- **Remediation:** Restrict allowed Host values on loopback binds to `localhost` and `127.0.0.1` only.
