# Application Security Review Findings

Repository: [ollama](https://github.com/forked-oss/ollama)

Total active findings: 14

## Unauthenticated pull/push SSRF to arbitrary registry hosts

**Severity:** high

**Location:** server/images.go

**Attacker:** Any client that can reach the Ollama HTTP API

**Controlled input:** Model name with http:// host and insecure:true on POST /api/pull or /api/push

**Attack path:** pullModelManifest issues server-side GET to URL parsed from model name without registry allowlist

**Impact:** SSRF to internal services and cloud metadata

## Network-exposed API has no server-side authentication

**Severity:** high

**Location:** server/routes.go

**Attacker:** Any host with network reachability to the listen address

**Controlled input:** Unauthenticated HTTP to /api/* and /v1/*

**Attack path:** GenerateRoutes registers all handlers without auth middleware; OLLAMA_AUTH is client-only

**Impact:** Remote inference abuse, model admin operations, resource exhaustion

## DNS rebinding bypass of loopback Host guard via .local/.internal suffix

**Severity:** high

**Location:** server/routes.go

**Attacker:** Remote web attacker with DNS-rebound .local/.internal hostname

**Controlled input:** Host header on loopback-bound Ollama

**Attack path:** allowedHost permits .local and .internal suffixes, bypassing allowedHostsMiddleware

**Impact:** Cross-origin drive-by against loopback-only deployments

## Unrecovered goroutine panic in CreateHandler via r.Info type assertion causes process crash DoS

**Severity:** high

**Location:** server/create.go

**Attacker:** Any unauthenticated network client that can reach /api/create

**Controlled input:** info object in JSON POST body with wrong types such as model_family integer instead of string

**Attack path:** CreateHandler goroutine has no recover and strFromInfo vFromInfo bare type assertions panic terminating entire process

**Impact:** Repeatable denial of service against Ollama server process

## Unauthenticated blob upload enables disk exhaustion denial of service

**Severity:** high

**Location:** server/routes.go

**Attacker:** Any unauthenticated client that can reach the Ollama HTTP API

**Controlled input:** Unbounded request body on POST /api/blobs/:digest

**Attack path:** CreateBlobHandler passes c.Request.Body to manifest.NewLayer which io.Copies entire stream to disk under blobs directory with no size limit

**Impact:** Repeatable disk exhaustion DoS against host and all models on exposed instances

## Hidden _debug_render_only leaks full rendered prompts without authentication

**Severity:** medium

**Location:** server/routes.go

**Attacker:** Any network client that can reach the Ollama HTTP API

**Controlled input:** JSON field _debug_render_only true on POST /api/generate or POST /api/chat

**Attack path:** GenerateHandler and ChatHandler render the full chat template and return debug_info.rendered_template without loading or running the model

**Impact:** Disclosure of system prompts, modelfile templates, embedded messages, and tool-injection formatting without GPU cost or inference

## Unbounded inference JSON body enables memory exhaustion denial of service

**Severity:** high

**Location:** server/routes.go

**Attacker:** Any network client that can reach the Ollama HTTP API

**Controlled input:** Multi-hundred-MB or larger JSON body with large images arrays or huge messages on POST /api/generate, /api/chat, or /api/embed

**Attack path:** Gin ShouldBindJSON reads and unmarshals the entire request body into memory with no MaxBytesReader or middleware size cap on inference routes

**Impact:** Repeatable memory exhaustion and process kill via concurrent oversized inference requests distinct from blob-upload disk exhaustion

## Unauthenticated cloud-proxied SSRF via experimental web_fetch and web_search

**Severity:** high

**Location:** server/routes.go

**Attacker:** Any client that can reach the unauthenticated Ollama HTTP API

**Controlled input:** url field in POST /api/experimental/web_fetch or query in POST /api/experimental/web_search JSON body

**Attack path:** WebFetchExperimentalHandler and WebSearchExperimentalHandler forward request bodies to ollama.com cloud endpoints via proxyCloudRequestWithPath without URL allowlisting; cloud service fetches attacker-supplied URLs

**Impact:** SSRF to internal networks and cloud metadata when instance cloud features are enabled or attacker has cloud auth

## Unbounded audio transcription upload enables memory exhaustion DoS

**Severity:** high

**Location:** middleware/openai.go

**Attacker:** Any unauthenticated client reaching POST /v1/audio/transcriptions

**Controlled input:** Multipart file field of arbitrary size

**Attack path:** ParseMultipartForm threshold only controls in-memory spill; io.ReadAll loads entire upload into heap with no cap then base64 expands in chat request

**Impact:** Remote memory exhaustion and process termination via oversized transcription uploads

## Remote model hostname check ignores port enabling SSRF to non-standard ports

**Severity:** medium

**Location:** server/routes.go

**Attacker:** Unauthenticated caller who can create models and invoke inference

**Controlled input:** remote_host such as ollama.com:4444 in POST /api/create

**Attack path:** CreateHandler stores host:port without allowlist validation; GenerateHandler checks only Hostname against OLLAMA_REMOTES ignoring port then proxies to attacker port

**Impact:** SSRF to arbitrary ports on allowlisted hosts including internal services when private hosts are in OLLAMA_REMOTES

## Permissive CORS allows browser file origins to drive localhost API

**Severity:** medium

**Location:** envconfig/config.go

**Attacker:** Malicious local HTML file browser extension or Electron webview page

**Controlled input:** Origin header such as file:// on requests to loopback-bound Ollama

**Attack path:** AllowedOrigins explicitly includes file:// app:// vscode-webview://; no API auth required; JS from local file can POST to 127.0.0.1:11434

**Impact:** Local-only attacker can run inference pull models and exfiltrate data without LAN access or DNS rebinding

## Unbounded body read on experimental cloud-proxy endpoints

**Severity:** medium

**Location:** server/cloud_proxy.go

**Attacker:** Any unauthenticated client reaching Ollama HTTP API

**Controlled input:** Multi-hundred-MB POST body to /api/experimental/web_search or /api/experimental/web_fetch

**Attack path:** readRequestBody calls io.ReadAll with no MaxBytesReader unlike zstd-capped inference routes

**Impact:** Memory exhaustion denial of service via oversized experimental endpoint requests

## Unauthenticated forced Ollama Cloud account disconnect

**Severity:** medium

**Location:** server/routes.go

**Attacker:** Any network client that can reach the Ollama HTTP API

**Controlled input:** POST /api/signout or DELETE /api/user/keys/:encodedKey with no authentication

**Attack path:** SignoutHandler reads the local id_ed25519 public key and calls client.Disconnect() against https://ollama.com, disconnecting the operator's cloud session.

**Impact:** Denial of cloud-linked features until the operator re-authenticates; disruptive on LAN-exposed instances.

## Unauthorized Ollama Cloud quota consumption via signed :cloud model proxy

**Severity:** medium

**Location:** server/cloud_proxy.go

**Attacker:** Unauthenticated client on an instance signed into Ollama Cloud

**Controlled input:** model field ending in :cloud on inference routes (/api/chat, /api/generate, /v1/chat/completions, etc.)

**Attack path:** cloudPassthroughMiddleware rewrites the model and signCloudProxyRequest signs outbound requests with ~/.ollama/id_ed25519, proxying inference to ollama.com billed to the victim's account.

**Impact:** Financial and quota abuse against the operator's Ollama Cloud account without possessing their credentials.
