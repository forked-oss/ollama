# Application Security Review Findings

Commit scanned: `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`

## 1. High: Unauthenticated pull/push SSRF to arbitrary registry hosts

- Severity: High
- Primary location: `server/images.go`
- Attacker: Any client that can reach the Ollama HTTP API
- Controlled input: Model name with `http://` host and `insecure:true` on `POST /api/pull` or `/api/push`
- Attack path: `pullModelManifest` issues server-side GET to URL parsed from model name without registry allowlist
- Impact: SSRF to internal services and cloud metadata
- Remediation: Restrict pull/push to an allowlisted registry set; block private/link-local/metadata targets after resolution

## 2. High: Network-exposed API has no server-side authentication

- Severity: High
- Primary location: `server/routes.go`
- Attacker: Any host with network reachability to the listen address
- Controlled input: Unauthenticated HTTP to `/api/*` and `/v1/*`
- Attack path: `GenerateRoutes` registers handlers without auth middleware; `OLLAMA_AUTH` is client-only
- Impact: Remote inference abuse, model administration, resource exhaustion
- Remediation: Enforce server-side authentication on all mutating and inference endpoints by default

## 3. High: DNS rebinding bypass of loopback Host guard via .local/.internal suffix

- Severity: High
- Primary location: `server/routes.go`
- Attacker: Remote web attacker with DNS-rebound `.local`/`.internal` hostname
- Controlled input: `Host` header on loopback-bound Ollama
- Attack path: `allowedHost` permits `.local` and `.internal` suffixes, bypassing `allowedHostsMiddleware`
- Impact: Cross-origin drive-by against loopback-only deployments
- Remediation: Tighten loopback Host checks; reject rebinding-prone suffixes unless explicitly configured
