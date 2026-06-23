# Application Security Review

Automated security findings for **ollama**.

- **Generated:** 2026-06-23 02:59 UTC
- **Active findings:** 7

## Summary

| Severity | Count |
|----------|------:|
| high | 6 |
| medium | 1 |

## Findings

### 1. DNS rebinding bypass of loopback Host guard via .local/.internal suffix

- **Severity:** high
- **Status:** active
- **Location:** server/routes.go
- **Commit:** c2f2d90a679317e443b0c35aa6d6d747cdd6c57b
- **Detected (PST):** 2026-06-01T00:12:00-07:00
- **Attacker:** Remote web attacker with DNS-rebound .local/.internal hostname
- **Controlled input:** Host header on loopback-bound Ollama
- **Attack path:** allowedHost permits .local and .internal suffixes, bypassing allowedHostsMiddleware
- **Impact:** Cross-origin drive-by against loopback-only deployments

### 2. Network-exposed API has no server-side authentication

- **Severity:** high
- **Status:** active
- **Location:** server/routes.go
- **Commit:** c2f2d90a679317e443b0c35aa6d6d747cdd6c57b
- **Detected (PST):** 2026-06-01T00:12:00-07:00
- **Attacker:** Any host with network reachability to the listen address
- **Controlled input:** Unauthenticated HTTP to /api/* and /v1/*
- **Attack path:** GenerateRoutes registers all handlers without auth middleware; OLLAMA_AUTH is client-only
- **Impact:** Remote inference abuse, model admin operations, resource exhaustion

### 3. Unauthenticated blob upload enables disk exhaustion denial of service

- **Severity:** high
- **Status:** active
- **Location:** server/routes.go
- **Commit:** c2f2d90a679317e443b0c35aa6d6d747cdd6c57b
- **Detected (PST):** 2026-06-17T19:00:33-07:00
- **Reported:** https://github.com/forked-oss/ollama/pull/33
- **Attacker:** Any unauthenticated client that can reach the Ollama HTTP API
- **Controlled input:** Unbounded request body on POST /api/blobs/:digest
- **Attack path:** CreateBlobHandler passes c.Request.Body to manifest.NewLayer which io.Copies entire stream to disk under blobs directory with no size limit
- **Impact:** Repeatable disk exhaustion DoS against host and all models on exposed instances

### 4. Unauthenticated pull/push SSRF to arbitrary registry hosts

- **Severity:** high
- **Status:** active
- **Location:** server/images.go
- **Commit:** c2f2d90a679317e443b0c35aa6d6d747cdd6c57b
- **Detected (PST):** 2026-06-01T00:12:00-07:00
- **Attacker:** Any client that can reach the Ollama HTTP API
- **Controlled input:** Model name with http:// host and insecure:true on POST /api/pull or /api/push
- **Attack path:** pullModelManifest issues server-side GET to URL parsed from model name without registry allowlist
- **Impact:** SSRF to internal services and cloud metadata

### 5. Unbounded inference JSON body enables memory exhaustion denial of service

- **Severity:** high
- **Status:** active
- **Location:** server/routes.go
- **Commit:** c2f2d90a679317e443b0c35aa6d6d747cdd6c57b
- **Detected (PST):** 2026-06-18T19:01:42-07:00
- **Reported:** https://github.com/forked-oss/ollama/pull/34
- **Attacker:** Any network client that can reach the Ollama HTTP API
- **Controlled input:** Multi-hundred-MB or larger JSON body with large images arrays or huge messages on POST /api/generate, /api/chat, or /api/embed
- **Attack path:** Gin ShouldBindJSON reads and unmarshals the entire request body into memory with no MaxBytesReader or middleware size cap on inference routes
- **Impact:** Repeatable memory exhaustion and process kill via concurrent oversized inference requests distinct from blob-upload disk exhaustion

### 6. Unrecovered goroutine panic in CreateHandler via r.Info type assertion causes process crash DoS

- **Severity:** high
- **Status:** active
- **Location:** server/create.go
- **Commit:** c2f2d90a679317e443b0c35aa6d6d747cdd6c57b
- **Detected (PST):** 2026-06-13T19:25:43-07:00
- **Reported:** https://github.com/forked-oss/ollama/pull/30
- **Attacker:** Any unauthenticated network client that can reach /api/create
- **Controlled input:** info object in JSON POST body with wrong types such as model_family integer instead of string
- **Attack path:** CreateHandler goroutine has no recover and strFromInfo vFromInfo bare type assertions panic terminating entire process
- **Impact:** Repeatable denial of service against Ollama server process

### 7. Hidden _debug_render_only leaks full rendered prompts without authentication

- **Severity:** medium
- **Status:** active
- **Location:** server/routes.go
- **Commit:** c2f2d90a679317e443b0c35aa6d6d747cdd6c57b
- **Detected (PST):** 2026-06-18T19:01:42-07:00
- **Reported:** https://github.com/forked-oss/ollama/pull/34
- **Attacker:** Any network client that can reach the Ollama HTTP API
- **Controlled input:** JSON field _debug_render_only true on POST /api/generate or POST /api/chat
- **Attack path:** GenerateHandler and ChatHandler render the full chat template and return debug_info.rendered_template without loading or running the model
- **Impact:** Disclosure of system prompts, modelfile templates, embedded messages, and tool-injection formatting without GPU cost or inference
