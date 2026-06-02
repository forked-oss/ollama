# Application Security Review — ollama

**Scanned commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`  
**Review date:** 2026-06-02 (scheduled cron)  
**Branch:** `cursor/application-security-review-1987`

## Summary

This review documents **3** validated finding(s) at medium severity or above.

## 1. [HIGH] Unauthenticated pull/push SSRF to arbitrary registry hosts

**Location:** `server/images.go`

**Attacker:** Any client reaching Ollama HTTP API

**Controlled input:** Model name with http:// host and insecure:true

**Attack path:** pullModelManifest server-side GET without allowlist

**Impact:** SSRF to internal services


## 2. [HIGH] Network-exposed API has no server-side authentication

**Location:** `server/routes.go`

**Attacker:** Any host with network reachability

**Controlled input:** Unauthenticated HTTP to /api/*

**Attack path:** GenerateRoutes has no auth middleware

**Impact:** Remote inference abuse and resource exhaustion


## 3. [HIGH] DNS rebinding bypass of loopback Host guard via .local/.internal suffix

**Location:** `server/routes.go`

**Attacker:** Remote web attacker with DNS-rebound hostname

**Controlled input:** Host header on loopback-bound Ollama

**Attack path:** allowedHost permits .local and .internal suffixes

**Impact:** Cross-origin drive-by on loopback deployments

