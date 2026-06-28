# Application Security Review

Commit: `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`

## New Findings (2026-06-27)

### Unbounded audio transcription upload enables memory exhaustion DoS (High)

- **Location:** `middleware/openai.go`
- **Attacker:** Any unauthenticated client reaching `POST /v1/audio/transcriptions`
- **Controlled input:** Multipart `file` field of arbitrary size
- **Attack path:** `ParseMultipartForm(25 << 20)` only sets the in-memory threshold; larger uploads spill to disk. `io.ReadAll(file)` then loads the entire file into heap with no cap, followed by base64 expansion in the chat request body.
- **Impact:** Remote memory exhaustion and process termination via oversized transcription uploads
- **Remediation:** Enforce `http.MaxBytesReader` on the request body and cap audio file size before `io.ReadAll`

### Remote model hostname check ignores port enabling SSRF to non-standard ports (Medium)

- **Location:** `server/routes.go`
- **Attacker:** Unauthenticated caller who can create models and invoke inference
- **Controlled input:** `remote_host` such as `ollama.com:4444` in `POST /api/create`
- **Attack path:** `CreateHandler` stores the full host:port in `config.RemoteHost` without allowlist validation. At inference time `GenerateHandler` checks only `remoteURL.Hostname()` against `OLLAMA_REMOTES`, ignoring the port, then proxies requests to the attacker-chosen port on an allowed host.
- **Impact:** SSRF to arbitrary ports on allowlisted hosts, including internal services when private hosts are configured in `OLLAMA_REMOTES`
- **Remediation:** Validate full host:port against an explicit allowlist at both model creation and inference time
