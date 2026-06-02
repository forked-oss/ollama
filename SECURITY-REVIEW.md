# Application Security Review — ollama

**Scanned commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`
**Review date:** 2026-06-02

## Summary

**6** validated finding(s) at medium severity or above.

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

### 4. [MEDIUM] Unauthenticated Ollama Cloud credential relay via experimental and cloud proxy endpoints

**Location:** `server/cloud_proxy.go`

**Attacker:** Any client with network access to Ollama HTTP API

**Controlled input:** POST to /api/experimental/web_search, /api/experimental/web_fetch, or :cloud model requests

**Attack path:** Handlers proxy to ollama.com signing with local ~/.ollama/id_ed25519 without server authentication

**Impact:** Burn victim cloud quota and trigger cloud-side URL fetch on victim Ollama Cloud account

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 5. [MEDIUM] Unauthenticated forced Ollama Cloud account disconnect via signout endpoint

**Location:** `server/routes.go`

**Attacker:** Any unauthenticated HTTP client with API access

**Controlled input:** POST /api/signout without authentication

**Attack path:** SignoutHandler loads local public key and calls client.Disconnect against ollama.com with signed auth

**Impact:** Denial of cloud features by unlinking victim machine from Ollama Cloud account

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 6. [MEDIUM] Unauthenticated unbounded blob upload enables disk exhaustion

**Location:** `server/routes.go`

**Attacker:** Any unauthenticated client with API access

**Controlled input:** Arbitrarily large HTTP body on POST /api/blobs/:digest

**Attack path:** CreateBlobHandler passes request body to manifest.NewLayer which io.Copies entire stream to disk without size cap

**Impact:** Disk exhaustion DoS preventing model operations

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.
