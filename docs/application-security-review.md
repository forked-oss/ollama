# Application Security Review

Commit: `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`  
Branch: `cursor/application-security-review-7b43`

## Findings

### 1. [High] Unauthenticated pull/push SSRF to arbitrary registry hosts

- **Location:** `server/images.go`
- **Attacker:** Any client reaching Ollama HTTP API
- **Controlled input:** Model name with http:// host and insecure:true
- **Attack path:** pullModelManifest server-side GET to attacker URL
- **Impact:** SSRF to internal/metadata
- **Remediation:** Registry allowlist and block private IPs

### 2. [High] Network-exposed API has no server-side authentication

- **Location:** `server/routes.go`
- **Attacker:** Any host with network reachability
- **Controlled input:** Unauthenticated HTTP to /api/* and /v1/*
- **Attack path:** GenerateRoutes has no auth middleware
- **Impact:** Remote inference abuse and admin ops
- **Remediation:** Require API tokens server-side

### 3. [High] DNS rebinding bypass of loopback Host guard via .local/.internal suffix

- **Location:** `server/routes.go`
- **Attacker:** Remote web attacker with DNS-rebound hostname
- **Controlled input:** Host header on loopback-bound Ollama
- **Attack path:** allowedHost permits .local and .internal suffixes
- **Impact:** Cross-origin drive-by on loopback deployments
- **Remediation:** Strict Host allowlist without suffix wildcards
