# Application Security Review Findings

**Scanned commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`
**Review date:** 2026-06-01 (scheduled automation)

Validated medium, high, and critical issues with end-to-end attack paths.

## Unauthenticated pull/push SSRF to arbitrary registry hosts

- **Severity:** high
- **Location:** `server/images.go`
- **Attacker:** Any API client
- **Controlled input:** Model name with http:// and insecure:true
- **Attack path:** pullModelManifest server-side GET
- **Impact:** SSRF to internal services

## Network-exposed API has no server-side authentication

- **Severity:** high
- **Location:** `server/routes.go`
- **Attacker:** Network client
- **Controlled input:** Unauthenticated /api/*
- **Attack path:** No auth middleware
- **Impact:** Remote inference and admin abuse

## DNS rebinding bypass of loopback Host guard via .local/.internal suffix

- **Severity:** high
- **Location:** `server/routes.go`
- **Attacker:** Remote web attacker
- **Controlled input:** Host header .local/.internal
- **Attack path:** allowedHost suffix bypass
- **Impact:** Drive-by against loopback deployments

