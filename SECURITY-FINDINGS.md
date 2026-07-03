# Application Security Review — ollama

**Scan commit:** `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`  
**Review date:** 2026-07-03 (PST)

No new findings this scan.

## Active findings inventory

| Severity | Location | Title |
|----------|----------|-------|
| high | server/images.go | Unauthenticated pull/push SSRF to arbitrary registry hosts |
| high | server/routes.go | Network-exposed API has no server-side authentication |
| high | server/routes.go | DNS rebinding bypass of loopback Host guard via .local/.internal suffix |
| high | server/create.go | Unrecovered goroutine panic in CreateHandler via r.Info type assertion causes process crash DoS |
| high | server/routes.go | Unauthenticated blob upload enables disk exhaustion denial of service |
| medium | server/routes.go | Hidden _debug_render_only leaks full rendered prompts without authentication |
| high | server/routes.go | Unbounded inference JSON body enables memory exhaustion denial of service |
| high | server/routes.go | Unauthenticated cloud-proxied SSRF via experimental web_fetch and web_search |
| high | middleware/openai.go | Unbounded audio transcription upload enables memory exhaustion DoS |
| medium | server/routes.go | Remote model hostname check ignores port enabling SSRF to non-standard ports |
| medium | envconfig/config.go | Permissive CORS allows browser file origins to drive localhost API |
| medium | server/cloud_proxy.go | Unbounded body read on experimental cloud-proxy endpoints |
| medium | server/routes.go | Unauthenticated forced Ollama Cloud account disconnect |
| medium | server/cloud_proxy.go | Unauthorized Ollama Cloud quota consumption via signed :cloud model proxy |

Findings tracked in automation memory (`ollama---flagged-vulnerabilities.json`).
