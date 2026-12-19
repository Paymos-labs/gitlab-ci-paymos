# Security Policy — `paymos-ci` (GitLab CI/CD Components)

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io** (see [Paymos Overview](https://paymos.io/docs/overview)). Do not open public GitLab or GitHub issues for undisclosed vulnerabilities.

## Security Architecture & Controls

### 1. Self-Contained Zero-Dependency Execution
- Every component in `templates/*/template.yml` embeds the exact audited zero-dependency Python 3.10+ standard-library runner (`scripts/paymos_ci.py`) executed via `python3 -IB -` inside a single-quoted heredoc.
- No external scripts are downloaded at CI runtime, no third-party `pip` packages are installed, and `-IB` isolates Python from `PYTHON*` environment variables and user site-packages.

### 2. YAML & Shell Injection Defense
- All `spec.inputs` string parameters enforce strict RE2-compatible `regex:` or `options:` allowlists at GitLab pipeline-compilation time.
- Zero `$[[ inputs.* ]]` placeholders appear inside any component `script:` block. Every user input is passed strictly through job `variables:` (`PAYMOS_CI_*`), preventing shell command injection.
- Credential options (`api_key_env`, `api_secret_env`, `webhook_secret_env`, `previous_secret_env`) accept **CI/CD variable names only**, never plaintext secrets, and reject raw Paymos key prefixes (`pk_*`, `rk_*`, `sk_*`, `whsec_*`, `wgt_*`) fail-closed.

### 3. Fail-Closed Sandbox Guard (`sandbox-smoke`)
- `templates/sandbox-smoke/template.yml` strictly enforces that the configured API key starts with `pk_test_` and the API secret starts with `sk_test_`.
- Production keys (`pk_live_*`, `sk_live_*`), Payout keys (`rk_live_*`, `rk_test_*`), and Widget keys (`wgt_*`) are refused before any network request is made.
- Every invoice response (`POST /v1/invoices`, `confirm-payment`, `simulate-payment`, and `GET /v1/invoices/{id}`) must assert `is_test: true` and validate any returned `payment_url` strictly against `https://paymos.io` or `https://*.paymos.io`.

### 4. Hardened HTTPS Transport & Canonical Signing
- Strictly pins the single canonical Paymos API origin `https://api.paymos.io` (HTTPS-only; cleartext `http://` and arbitrary hosts are refused).
- Enforces TLS 1.2+ with hostname and certificate verification via an explicit `OpenerDirector` (zero default `HTTPHandler`, `FileHandler`, `FTPHandler`, `DataHandler`, or `UnknownHandler`), `ProxyHandler({})`, DNS-resolved global IP validation (SSRF protection), `NoRedirectHandler` rejecting all HTTP `3xx` redirects fail-closed so signed `Authorization` headers never leak across redirects, and a 2 MiB response streaming bound with wall-clock deadline.
- Signs requests using canonical Paymos HMAC-SHA256 (`Authorization: HMAC-SHA256 {key}:{base64}` and `X-Request-Timestamp`) where bodyless requests hash to the empty string `""`.

### 5. Offline Webhook Verification & Secret Redaction
- `templates/verify-webhook/template.yml` runs 100% offline over exact raw regular-file bytes (`O_NOFOLLOW`, `O_NONBLOCK`, `fstat` regular-file verification, 2 MiB cap).
- Uses constant-time `hmac.compare_digest` across all `(secret, v1_digest)` pairs with zero early-exit timing leaks, supporting dual-`v1=` header rotation, `previous_secret_env` key rotation, and configurable replay-window enforcement (default `300s`).
- All stdout/stderr summaries and RFC 9457 `ProblemDetails` error payloads (`type: https://paymos.io/docs/errors/codes#<code>`) automatically scrub explicit secrets, Paymos credential tokens, HMAC headers, webhook signatures, and obfuscated encodings without leaking raw exception messages.
