# Application Security Review (2026-06-01)

Commit: `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`

## Findings

### HIGH: Unauthenticated pull/push SSRF to arbitrary registry hosts

| Field | Detail |
|-------|--------|
| **Location** | `server/images.go` |
| **Attacker** | Any client that can reach the Ollama HTTP API |
| **Controlled input** | Model name in `POST /api/pull` or `/api/push` with `http://` host and `"insecure": true` |
| **Attack path** | `ParseNameBare()` accepts `scheme://host/...`. `pullModelManifest()` builds `requestURL` from the parsed name and issues server-side HTTP GET. Pull/push routes are unauthenticated. Inference remote-model paths use `Remotes()` allowlisting; pull/push do not. |
| **Impact** | SSRF to internal networks and cloud metadata; response data reflected in errors/streams |
| **Remediation** | Allowlist registry hosts for pull/push, block private/link-local targets, require authentication for admin APIs |

### HIGH: Network-exposed API has no server-side authentication

| Field | Detail |
|-------|--------|
| **Location** | `server/routes.go` |
| **Attacker** | Any host with network reachability to the listen address |
| **Controlled input** | Unauthenticated HTTP to `/api/*` and `/v1/*` |
| **Attack path** | `GenerateRoutes()` registers inference and admin handlers without auth middleware. `OLLAMA_AUTH` signs outgoing client requests only (`api/client.go`); the server does not verify it. Docker defaults to `0.0.0.0:11434`. |
| **Impact** | Remote abuse of inference, model pull/push/delete, blob upload, and resource exhaustion |
| **Remediation** | Bind to loopback by default in containers, add optional API token middleware, document network isolation |

### MEDIUM: DNS rebinding bypass of loopback Host guard via `.local`/`.internal`

| Field | Detail |
|-------|--------|
| **Location** | `server/routes.go` |
| **Attacker** | Remote site controlling a hostname ending in `.local` or `.internal` that resolves to `127.0.0.1` |
| **Controlled input** | `Host` header (e.g. `evil.local`) on loopback-bound Ollama |
| **Attack path** | `allowedHostsMiddleware` rejects unknown hosts on loopback binds, but `allowedHost()` permits any suffix `.local`, `.internal`, or `localhost`. Attacker page at `http://evil.local:11434` passes the guard and invokes state-changing APIs cross-origin. |
| **Impact** | Drive-by attacks against loopback-only deployments (delete models, SSRF via pull, inference abuse) |
| **Remediation** | Remove broad mDNS suffix allowlist or require explicit `OLLAMA_ORIGINS` for non-loopback Host values |
