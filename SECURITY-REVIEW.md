# Application Security Review — ollama

**Scanned commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`
**Review date:** 2026-06-02

## Summary

**3** validated finding(s) at medium severity or above.

### 1. [HIGH] Unauthenticated pull/push SSRF to arbitrary registry hosts

**Location:** `server/images.go`

**Attacker:** Any client that can reach the Ollama HTTP API

**Controlled input:** Model name with http:// host and insecure:true on POST /api/pull or /api/push

**Attack path:** pullModelManifest issues server-side GET to URL parsed from model name without registry allowlist

**Impact:** SSRF to internal services and cloud metadata

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 2. [HIGH] Network-exposed API has no server-side authentication

**Location:** `server/routes.go`

**Attacker:** Any host with network reachability to the listen address

**Controlled input:** Unauthenticated HTTP to /api/* and /v1/*

**Attack path:** GenerateRoutes registers all handlers without auth middleware; OLLAMA_AUTH is client-only

**Impact:** Remote inference abuse, model admin operations, resource exhaustion

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 3. [HIGH] DNS rebinding bypass of loopback Host guard via .local/.internal suffix

**Location:** `server/routes.go`

**Attacker:** Remote web attacker with DNS-rebound .local/.internal hostname

**Controlled input:** Host header on loopback-bound Ollama

**Attack path:** allowedHost permits .local and .internal suffixes, bypassing allowedHostsMiddleware

**Impact:** Cross-origin drive-by against loopback-only deployments

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.
