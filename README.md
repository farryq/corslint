# corslint

Zero-dependency local **CORS, CSP & HTTP Security Headers** static auditor for Express, Fastify, Next.js, Vercel, Netlify, Nginx, and FastAPI — catches wildcard+credentials, Origin reflection, `unsafe-inline`/`unsafe-eval` CSP, short HSTS `max-age`, missing cookie flags, and `"null"` origins in CI.

## Quick Start

```bash
npx @farryq/corslint --demo
npx @farryq/corslint . --sarif > corslint.sarif
```

## Rules (8)
- `HDR001-CORS-WILDCARD-CREDENTIALS` (Critical) — wildcard/permissive origin + `credentials: true`
- `HDR002-CORS-REFLECT-ORIGIN` (Critical) — echoing `req.headers.origin` without allowlist
- `HDR003-CSP-UNSAFE-INLINE` (High) — `'unsafe-inline'` in Content-Security-Policy
- `HDR004-CSP-UNSAFE-EVAL` (High) — `'unsafe-eval'` in Content-Security-Policy
- `HDR005-HSTS-SHORT-MAX-AGE` (Medium) — HSTS `max-age` < 6 months (15552000s)
- `HDR006-X-POWERED-BY-EXPOSED` (Low) — exposed `X-Powered-By` fingerprint
- `HDR007-COOKIE-MISSING-FLAGS` (High) — `Set-Cookie` missing `HttpOnly` or `Secure`
- `HDR008-CORS-NULL-ORIGIN` (High) — allowing `"null"` CORS origin

## License
MIT

## CI Baseline Diffing & PR Markdown (v0.2.0)

```bash
# Snapshot existing findings once
npx @farryq/corslint . --save-baseline .corslint-baseline.json

# Fail PRs only on newly introduced issues + emit Markdown summary
npx @farryq/corslint . --baseline .corslint-baseline.json --fail-on high --markdown
```

Supports optional `.corslintrc.json` config (`ignoreRules`, `failOn`, `baseline`).

## Inline Suppression & GitHub Action (v0.3.0)

Silence vetted exceptions right at the line of code:
```text
// corslint-disable-next-line RULE_ID
# corslint-disable-line
```

Write reports cleanly to disk with `--output report.sarif`, or use directly in GitHub Actions:
```yaml
- uses: farryq/corslint@v0.3.0
  with:
    path: .
    fail-on: high
    sarif-file: corslint.sarif
```
