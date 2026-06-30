# Security Review — 2026-06-30

Commit scanned: `c2f2d90a679317e443b0c35aa6d6d747cdd6c57b`

**Findings:** 12 (no new findings in this scan)

## Known findings

- **High:** DNS rebinding bypass of loopback Host guard via .local/.internal suffix
- **High:** Network-exposed API has no server-side authentication
- **High:** Unauthenticated blob upload enables disk exhaustion denial of service
- **High:** Unauthenticated cloud-proxied SSRF via experimental web_fetch and web_search
- **High:** Unauthenticated pull/push SSRF to arbitrary registry hosts
- **High:** Unbounded audio transcription upload enables memory exhaustion DoS
- **High:** Unbounded inference JSON body enables memory exhaustion denial of service
- **High:** Unrecovered goroutine panic in CreateHandler via r.Info type assertion causes process crash DoS
- **Medium:** Hidden _debug_render_only leaks full rendered prompts without authentication
- **Medium:** Permissive CORS allows browser file origins to drive localhost API
- **Medium:** Remote model hostname check ignores port enabling SSRF to non-standard ports
- **Medium:** Unbounded body read on experimental cloud-proxy endpoints
