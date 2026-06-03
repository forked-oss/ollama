# Application Security Review — Ollama

**Commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`  
**Scanned:** 2026-06-02

## Findings

### 1. [HIGH] Unauthenticated pull/push SSRF to arbitrary registry hosts

**Location:** `server/images.go`  
**Attacker:** Any client reaching the Ollama HTTP API  
**Controlled input:** Model name with `http://` host and `insecure:true` on pull/push  
**Attack path:** `pullModelManifest` issues server-side GET without registry allowlist  
**Impact:** SSRF to internal services and cloud metadata

### 2. [HIGH] Network-exposed API has no server-side authentication

**Location:** `server/routes.go`  
**Attacker:** Any host with network reachability to the listen address  
**Controlled input:** Unauthenticated HTTP to `/api/*` and `/v1/*`  
**Attack path:** Routes registered without auth middleware  
**Impact:** Remote inference abuse, model admin, resource exhaustion

### 3. [HIGH] DNS rebinding bypass of loopback Host guard via `.local`/`.internal` suffix

**Location:** `server/routes.go`  
**Attacker:** Remote web attacker with DNS-rebound hostname  
**Controlled input:** `Host` header on loopback-bound Ollama  
**Attack path:** `allowedHost` permits `.local` and `.internal` suffixes  
**Impact:** Cross-origin drive-by against loopback-only deployments
