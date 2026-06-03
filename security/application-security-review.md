# Application Security Review

Repository: **ollama**
Scanned commit: `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`
Branch: `cursor/application-security-review-6a2c`

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [HIGH] Unauthenticated pull/push SSRF to arbitrary registry hosts

- **Location:** `server/images.go`
- **Attacker:** Any client that can reach the Ollama HTTP API
- **Controlled input:** Model name with http:// host on POST /api/pull or /api/push
- **Attack path:** pullModelManifest issues server-side GET without registry allowlist
- **Impact:** SSRF to internal services and cloud metadata
- **Remediation:** Restrict pull/push to configured registries.

## 2. [HIGH] Network-exposed API has no server-side authentication

- **Location:** `server/routes.go`
- **Attacker:** Any host with network reachability to the listen address
- **Controlled input:** Unauthenticated HTTP to /api/* and /v1/*
- **Attack path:** GenerateRoutes registers handlers without auth middleware
- **Impact:** Remote inference abuse and resource exhaustion
- **Remediation:** Require server-side API tokens for non-loopback binds.

## 3. [HIGH] DNS rebinding bypass of loopback Host guard via .local/.internal suffix

- **Location:** `server/routes.go`
- **Attacker:** Remote web attacker with DNS-rebound hostname
- **Controlled input:** Host header on loopback-bound Ollama
- **Attack path:** allowedHost permits .local and .internal suffixes
- **Impact:** Cross-origin drive-by against loopback-only deployments
- **Remediation:** Remove broad .local/.internal allowances on loopback.
