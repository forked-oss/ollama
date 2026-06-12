# Application Security Review — ollama

**Scanned commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`
**Review date:** 2026-06-11 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.

## [HIGH] Unauthenticated pull/push SSRF to arbitrary registry hosts

- **Location:** `server/images.go`
- **Attacker:** Any API client
- **Controlled input:** Model name with http:// and insecure:true
- **Attack path:** pullModelManifest GETs attacker URL
- **Impact:** SSRF to internal services

## [HIGH] Network-exposed API has no server-side authentication

- **Location:** `server/routes.go`
- **Attacker:** Any reachable client
- **Controlled input:** Unauthenticated /api/* requests
- **Attack path:** No auth middleware on routes
- **Impact:** Remote inference abuse and admin ops

## [HIGH] DNS rebinding bypass via .local/.internal Host suffix

- **Location:** `server/routes.go`
- **Attacker:** Remote web attacker
- **Controlled input:** Host header on loopback binding
- **Attack path:** allowedHost permits .local and .internal
- **Impact:** Cross-origin drive-by on loopback

## [MEDIUM] Unauthenticated blob upload enables disk exhaustion [NEW]

- **Location:** `server/routes.go`
- **Attacker:** Any API client
- **Controlled input:** POST /api/blobs/:digest body
- **Attack path:** NewLayer streams to disk before digest check without size limit
- **Impact:** Disk exhaustion DoS
