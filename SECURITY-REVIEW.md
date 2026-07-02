# Ollama Security Review

Commit: `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`

## New findings (2026-07-01)

### Medium: Unauthenticated forced Ollama Cloud account disconnect

- **Location:** `server/routes.go`
- **Attacker:** Any network client that can reach the Ollama HTTP API
- **Controlled input:** `POST /api/signout` or `DELETE /api/user/keys/:encodedKey` with no authentication
- **Attack path:** `SignoutHandler` reads the local `id_ed25519` public key and calls `client.Disconnect()` against `https://ollama.com`, disconnecting the operator's cloud session.
- **Impact:** Denial of cloud-linked features until the operator re-authenticates; disruptive on LAN-exposed instances.
- **Remediation:** Require local authentication before cloud sign-out operations.

### Medium: Unauthorized Ollama Cloud quota consumption via signed :cloud model proxy

- **Location:** `server/cloud_proxy.go`
- **Attacker:** Unauthenticated client on an instance signed into Ollama Cloud
- **Controlled input:** `model` field ending in `:cloud` on inference routes (`/api/chat`, `/api/generate`, `/v1/chat/completions`, etc.)
- **Attack path:** `cloudPassthroughMiddleware` rewrites the model and `signCloudProxyRequest` signs outbound requests with `~/.ollama/id_ed25519`, proxying inference to `ollama.com` billed to the victim's account.
- **Impact:** Financial and quota abuse against the operator's Ollama Cloud account without possessing their credentials.
- **Remediation:** Require authentication before proxying signed cloud requests.

## Previously reported findings

| Severity | Title |
|----------|-------|
| High | Unauthenticated pull/push SSRF to arbitrary registry hosts |
| High | Network-exposed API has no server-side authentication |
| High | DNS rebinding bypass of loopback Host guard |
| High | Unrecovered goroutine panic in CreateHandler causes process crash DoS |
| High | Unauthenticated blob upload enables disk exhaustion DoS |
| Medium | Hidden _debug_render_only leaks full rendered prompts |
| High | Unbounded inference JSON body enables memory exhaustion DoS |
| High | Unauthenticated cloud-proxied SSRF via experimental web_fetch and web_search |
| High | Unbounded audio transcription upload enables memory exhaustion DoS |
| Medium | Remote model hostname check ignores port enabling SSRF |
| Medium | Permissive CORS allows browser file origins to drive localhost API |
| Medium | Unbounded body read on experimental cloud-proxy endpoints |
