# Application Security Review — ollama

**Scanned commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`
**Review date:** 2026-06-17 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [HIGH] Unauthenticated pull/push SSRF to arbitrary registry hosts

- **Location:** `server/images.go`
- **Attacker:** Any client that can reach the Ollama HTTP API
- **Controlled input:** Model name with http:// host and insecure:true on POST /api/pull or /api/push
- **Attack path:** pullModelManifest issues server-side GET to URL parsed from model name without registry allowlist
- **Impact:** SSRF to internal services and cloud metadata

## 2. [HIGH] Network-exposed API has no server-side authentication

- **Location:** `server/routes.go`
- **Attacker:** Any host with network reachability to the listen address
- **Controlled input:** Unauthenticated HTTP to /api/* and /v1/*
- **Attack path:** GenerateRoutes registers all handlers without auth middleware; OLLAMA_AUTH is client-only
- **Impact:** Remote inference abuse, model admin operations, resource exhaustion

## 3. [HIGH] DNS rebinding bypass of loopback Host guard via .local/.internal suffix

- **Location:** `server/routes.go`
- **Attacker:** Remote web attacker with DNS-rebound .local/.internal hostname
- **Controlled input:** Host header on loopback-bound Ollama
- **Attack path:** allowedHost permits .local and .internal suffixes, bypassing allowedHostsMiddleware
- **Impact:** Cross-origin drive-by against loopback-only deployments

## 4. [HIGH] Unrecovered goroutine panic in CreateHandler via r.Info type assertion causes process crash DoS

- **Location:** `server/create.go`
- **Attacker:** Any unauthenticated network client that can reach /api/create
- **Controlled input:** info object in JSON POST body with wrong types such as model_family integer instead of string
- **Attack path:** CreateHandler goroutine has no recover and strFromInfo vFromInfo bare type assertions panic terminating entire process
- **Impact:** Repeatable denial of service against Ollama server process

## 5. [HIGH] Unauthenticated blob upload enables disk exhaustion denial of service *(new this scan)*

- **Location:** `server/routes.go`
- **Attacker:** Any unauthenticated client that can reach the Ollama HTTP API
- **Controlled input:** Unbounded request body on POST /api/blobs/:digest
- **Attack path:** CreateBlobHandler passes c.Request.Body to manifest.NewLayer which io.Copies entire stream to disk under blobs directory with no size limit
- **Impact:** Repeatable disk exhaustion DoS against host and all models on exposed instances
