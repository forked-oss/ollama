# Application Security Review — ollama

**Scan date:** 2026-06-02 (Pacific)
**Commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`
**Branch:** `cursor/application-security-review-126f`

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer tracking; follow each project's security disclosure process before public discussion.

## 1. [HIGH] Unauthenticated pull/push SSRF to arbitrary registry hosts

- **Location:** `server/images.go`
- **Impact:** SSRF to internal services and cloud metadata

## 2. [HIGH] Network-exposed API has no server-side authentication

- **Location:** `server/routes.go`
- **Impact:** Remote inference abuse, model admin operations, resource exhaustion

## 3. [HIGH] DNS rebinding bypass of loopback Host guard via .local/.internal suffix

- **Location:** `server/routes.go`
- **Impact:** Cross-origin drive-by against loopback-only deployments

## Remediation priorities

Address high-severity items first. Each finding should be verified on the scanned commit before patch design.
