# Security Review — 2026-07-01

Commit scanned: `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`

**Findings:** 12 (no new findings in this scan)

## All tracked findings

- **High:** Unauthenticated pull/push SSRF to arbitrary registry hosts
- **Medium:** Network-exposed API has no server-side authentication
- **High:** DNS rebinding bypass of loopback Host guard via .local/.internal suffix
- **High:** Unrecovered goroutine panic in CreateHandler via r.Info type assertion causes process crash DoS
- **High:** Unauthenticated blob upload enables disk exhaustion denial of service
- **High:** Hidden _debug_render_only leaks full rendered prompts without authentication
- **High:** Unbounded inference JSON body enables memory exhaustion denial of service
- **High:** Unauthenticated cloud-proxied SSRF via experimental web_fetch and web_search
- **Medium:** Unbounded audio transcription upload enables memory exhaustion DoS
- **High:** Remote model hostname check ignores port enabling SSRF to non-standard ports
- **Medium:** Permissive CORS allows browser file origins to drive localhost API
- **Medium:** Unbounded body read on experimental cloud-proxy endpoints
