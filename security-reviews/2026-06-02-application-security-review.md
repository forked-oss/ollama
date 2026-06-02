# Application Security Review — ollama

**Scanned commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`  
**Review date:** 2026-06-02 (scheduled cron)  
**Branch:** `cursor/application-security-review-0a64`

## Summary

This review documents **3** validated finding(s) at medium severity or above.

## 1. [HIGH] Unauthenticated pull/push SSRF to arbitrary registry hosts

**Location:** `server/images.go`

**Attacker:** Any client reaching Ollama HTTP API

**Controlled input:** Model name with http:// host and insecure:true on pull/push

**Attack path:** pullModelManifest issues server-side GET without registry allowlist

**Impact:** SSRF to internal services and cloud metadata

**Remediation:** Restrict pull/push to trusted registries

## 2. [HIGH] Network-exposed API has no server-side authentication

**Location:** `server/routes.go`

**Attacker:** Any host with network reachability

**Controlled input:** Unauthenticated HTTP to /api/* and /v1/*

**Attack path:** GenerateRoutes registers handlers without auth middleware

**Impact:** Remote inference abuse and resource exhaustion

**Remediation:** Require authentication for non-loopback binds

## 3. [HIGH] DNS rebinding bypass of loopback Host guard via .local/.internal suffix

**Location:** `server/routes.go`

**Attacker:** Remote web attacker with DNS-rebound hostname

**Controlled input:** Host header on loopback-bound Ollama

**Attack path:** allowedHost permits .local and .internal suffixes bypassing middleware

**Impact:** Cross-origin drive-by against loopback deployments

**Remediation:** Remove broad suffix allowlist; pin exact hostnames
