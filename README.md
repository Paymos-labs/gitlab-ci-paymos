# Paymos GitLab CI/CD Components (`paymos-ci`)

[![CI](https://github.com/Paymos-labs/gitlab-ci-paymos/actions/workflows/ci.yml/badge.svg)](https://github.com/Paymos-labs/gitlab-ci-paymos/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Official zero-dependency GitLab CI/CD Catalog components for [Paymos](https://paymos.io) — verify Paymos `X-Webhook-Signature` HMAC-SHA256 payloads offline, validate GitLab runner connectivity, credentials, and clock alignment against `https://api.paymos.io/v1/time`, and run fail-closed Sandbox invoice smoke checks in your pipelines.

## About Paymos

[Paymos](https://paymos.io) is a **custodial** crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger).

- **Supported settlement assets:** **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimal places) and **gold-backed `XAUT`** (6 decimal places). See [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies).
- **Mainnet networks:** **13 deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only).
- **Fiat invoice pricing:** **45 ISO 4217 fiat currencies** (`JPY`, `KRW`, `VND`, `CLP` with 0 decimals; `BHD`, `KWD` with 3 decimals; 39 currencies with 2 decimals).
- **Fees:** **1.0%** standard incoming processing fee per settled transfer (floored/rounded down; configurable 0–100% payer pass-through; reduced down to **0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Single API origin:** Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) use `https://api.paymos.io`. Hosted checkout links use `https://checkout.paymos.io/invoice/{invoice_id}`.

## Included Components (`v1.0.0`)

| Component | Path | Purpose | Network |
| --- | --- | --- | --- |
| `verify-webhook` | `templates/verify-webhook/template.yml` | Offline `X-Webhook-Signature` HMAC-SHA256 verification with `previous_secret_env` rotation, replay window, and constant-time compare. | Offline (none) |
| `check-time` | `templates/check-time/template.yml` | Signed `GET /v1/time` connectivity check, optional read-only credential probe, and CI runner clock-skew verification against `https://api.paymos.io`. | `https://api.paymos.io` |
| `sandbox-smoke` | `templates/sandbox-smoke/template.yml` | End-to-end Paymos Sandbox invoice smoke check (`POST /v1/invoices`, optional `confirm-payment` + `simulate-payment`, and `GET /v1/invoices/{id}`). **Refuses live (`pk_live_*`) and payout (`rk_*`) keys fail-closed.** | `https://api.paymos.io` |

Every component is **100% self-contained** (pure Python 3.10+ standard library embedded inside the component template and executed via `python3 -IB -`), installs **zero third-party runtime packages**, never downloads remote scripts, and passes all inputs strictly through GitLab job `variables:` with zero shell interpolation.

---

## Quick Start

Store your Paymos secrets as **Masked** (and where appropriate **Protected**) GitLab CI/CD variables under **Settings > CI/CD > Variables** — never commit raw secrets in `.gitlab-ci.yml`.

### 1. Offline Webhook Verification (`verify-webhook`)

Verify a captured webhook payload or committed fixture offline using constant-time HMAC-SHA256 verification (`X-Webhook-Signature: t=<unix>,v1=<64-lower-hex>[,v1=...]`) with optional previous-secret rotation:

```yaml
include:
  - component: gitlab.com/paymos-labs/paymos-ci/verify-webhook@v1.0.0
    inputs:
      stage: test
      payload_file: tests/fixtures/invoice_paid.json
      signature_header_env: PAYMOS_WEBHOOK_SIGNATURE
      webhook_secret_env: PAYMOS_WEBHOOK_SECRET
      previous_secret_env: PAYMOS_WEBHOOK_SECRET_PREVIOUS
      tolerance_seconds: 300
      expected_event_type: invoice.paid
```

For static committed test vectors with a historical timestamp, set `ignore_timestamp: true` and optionally pass a literal `signature_header`:

```yaml
include:
  - component: gitlab.com/paymos-labs/paymos-ci/verify-webhook@v1.0.0
    inputs:
      job_name: paymos-verify-static-fixture
      payload_file: tests/fixtures/static_invoice_paid.json
      signature_header: "t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
      webhook_secret_env: PAYMOS_WEBHOOK_SECRET
      ignore_timestamp: true
```

### 2. Connectivity, Credentials & Clock-Skew Check (`check-time`)

Verify reachability to `https://api.paymos.io`, detect CI runner clock drift before signed API calls fail, and verify your Paymos credentials:

```yaml
include:
  - component: gitlab.com/paymos-labs/paymos-ci/check-time@v1.0.0
    inputs:
      stage: test
      api_key_env: PAYMOS_API_KEY
      api_secret_env: PAYMOS_API_SECRET
      require_auth: true
      verify_credentials: true
      max_clock_skew_seconds: 60
      timeout_seconds: 15
```

> **Note:** When `require_auth: true` (default), `check-time` signs `GET /v1/time` using canonical `Authorization: HMAC-SHA256 {key}:{base64}` and `X-Request-Timestamp` headers. When `verify_credentials: true` (default), it also executes a signed read-only probe (`GET /v1/invoices?limit=1` for `pk_*` Payment keys, or `GET /v1/balances` for `rk_*` Payout keys) to confirm credentials are accepted. Set `require_auth: false` to run an unauthenticated clock-skew check only, or `verify_credentials: false` if using an IP-restricted Payout key on shared runners.

### 3. Fail-Closed Sandbox Invoice Smoke Check (`sandbox-smoke`)

Run an end-to-end Paymos Sandbox invoice creation, optional payment confirmation + simulation, and read-back verification against `https://api.paymos.io`. **Keys not starting with `pk_test_` (including `pk_live_*`, `rk_live_*`, `rk_test_*`, and `wgt_*`) are refused fail-closed before any network request.**

```yaml
include:
  - component: gitlab.com/paymos-labs/paymos-ci/sandbox-smoke@v1.0.0
    inputs:
      stage: test
      api_key_env: PAYMOS_SANDBOX_API_KEY
      api_secret_env: PAYMOS_SANDBOX_API_SECRET
      project_id_env: PAYMOS_SANDBOX_PROJECT_ID
      amount: "10.00"
      currency: USD
      token: USDT
      network: TRC20
      simulate_payment: true
      simulate_stage: paid
      json_output: true
```

---

## Component Input Reference

### `verify-webhook`

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| `stage` | `string` | `test` | GitLab CI stage for the job. |
| `job_name` | `string` | `paymos-verify-webhook` | Generated GitLab CI job name. |
| `image` | `string` | `python:3.12-slim` | Container image with Python 3.10+. |
| `payload_file` | `string` | *(required)* | Regular file path containing raw UTF-8 webhook payload bytes. |
| `signature_header` | `string` | `""` | Optional literal `X-Webhook-Signature` header for static fixtures. |
| `signature_header_env` | `string` | `PAYMOS_WEBHOOK_SIGNATURE` | CI/CD variable name holding `X-Webhook-Signature`. |
| `webhook_secret_env` | `string` | `PAYMOS_WEBHOOK_SECRET` | CI/CD variable name holding active `whsec_*` secret (or comma-separated secrets). |
| `previous_secret_env` | `string` | `""` | Optional CI/CD variable name holding the previous `whsec_*` secret during rotation. |
| `tolerance_seconds` | `number` | `300` | Replay protection window in seconds (`0`–`86400`). |
| `ignore_timestamp` | `boolean` | `false` | Disable timestamp age check for static committed fixtures only. |
| `expected_event_type` | `string` | `""` | Optional assertion against one of the 18 canonical Paymos webhook event types. |
| `require_canonical_event_type` | `boolean` | `true` | Reject unrecognized `event_type` values. |
| `max_body_bytes` | `number` | `1048576` | Maximum payload file size in bytes (`1`–`2097152`). |
| `json_output` | `boolean` | `false` | Emit scrubbed JSON summary to stdout. |

### `check-time`

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| `stage` | `string` | `test` | GitLab CI stage for the job. |
| `job_name` | `string` | `paymos-check-time` | Generated GitLab CI job name. |
| `image` | `string` | `python:3.12-slim` | Container image with Python 3.10+. |
| `api_key_env` | `string` | `PAYMOS_API_KEY` | CI/CD variable name holding `pk_*` or `rk_*` key. |
| `api_secret_env` | `string` | `PAYMOS_API_SECRET` | CI/CD variable name holding matching `sk_*` secret. |
| `require_auth` | `boolean` | `true` | Require credentials and sign `GET /v1/time` with HMAC-SHA256. |
| `verify_credentials` | `boolean` | `true` | Execute signed read-only probe (`GET /v1/invoices?limit=1` or `GET /v1/balances`). |
| `max_clock_skew_seconds` | `number` | `60` | Maximum allowed absolute runner clock drift in seconds (`0`–`3600`). |
| `timeout_seconds` | `number` | `15` | Per-request HTTP timeout in seconds (`1`–`120`). |
| `json_output` | `boolean` | `false` | Emit scrubbed JSON summary to stdout. |

### `sandbox-smoke`

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| `stage` | `string` | `test` | GitLab CI stage for the job. |
| `job_name` | `string` | `paymos-sandbox-smoke` | Generated GitLab CI job name. |
| `image` | `string` | `python:3.12-slim` | Container image with Python 3.10+. |
| `api_key_env` | `string` | `PAYMOS_API_KEY` | CI/CD variable name holding a Sandbox Payment key (`pk_test_*` ONLY). |
| `api_secret_env` | `string` | `PAYMOS_API_SECRET` | CI/CD variable name holding a Sandbox API secret (`sk_test_*` ONLY). |
| `project_id` | `string` | `""` | Optional literal Sandbox project ID (`prj_*`). |
| `project_id_env` | `string` | `PAYMOS_PROJECT_ID` | CI/CD variable name holding Sandbox project ID (`prj_*`). |
| `amount` | `string` | `"10.00"` | Positive decimal string amount matching currency minor-unit precision. |
| `currency` | `string` | `USD` | Any of the 45 ISO 4217 fiat currencies or 5 crypto settlement assets (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`). |
| `token` | `string` | `""` | Settlement asset (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`) used for `confirm-payment`. |
| `network` | `string` | `""` | Deposit network (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`). |
| `external_order_id` | `string` | `""` | Optional custom order ID (auto-generated from `CI_JOB_ID` when omitted). |
| `simulate_payment` | `boolean` | `false` | Run `confirm-payment` (when `awaiting_client`) + `POST /v1/sandbox/invoices/{id}/simulate-payment`. |
| `simulate_stage` | `string` | `paid` | Simulation stage: `paid`, `overpaid`, `underpay`, or `cancel`. |
| `timeout_seconds` | `number` | `15` | Per-request HTTP timeout in seconds (`1`–`120`). |
| `json_output` | `boolean` | `false` | Emit scrubbed JSON summary to stdout. |

---

## Security & Wire Contract Guarantees

- **Strict HTTPS origin pin:** Hard-pinned to `https://api.paymos.io` with TLS 1.2+, certificate verification, and `NoRedirectHandler` rejecting every HTTP `3xx` redirect so `Authorization` headers never leak.
- **Canonical request signing:** `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}` where bodyless requests hash to `""` (never `sha256("")`), sent as `Authorization: HMAC-SHA256 {key}:{base64}` and `X-Request-Timestamp`.
- **Zero secret leaks:** Secrets are scrubbed across raw, JSON-escaped, percent-encoded, and base64 forms before printing; errors emit safe RFC 9457 `ProblemDetails` JSON (`https://paymos.io/docs/errors/codes#<code>`).
- **20/20 Conformance Vectors:** Verified in CI against all 20 canonical Paymos signing and webhook test vectors.

## Development & Release

```bash
# Re-sync templates after editing scripts/paymos_ci.py
python3 scripts/sync_templates.py

# Verify templates match scripts/paymos_ci.py
python3 scripts/sync_templates.py --check

# Lint and run all unit, conformance, security, and template parity tests
ruff check .
pytest -W error tests
```

Pushing a semantic version tag matching `vX.Y.Z` or `X.Y.Z` (for example `v1.0.0` or `1.0.0`) runs `.gitlab-ci.yml` (`test-and-validate` + native component `self-test-verify-webhook`, followed by `create-release`) and publishes the version to the GitLab CI/CD Catalog.

## Documentation & Resources

- [Paymos Overview & API Reference](https://paymos.io/docs/overview)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Webhooks Overview](https://paymos.io/docs/webhooks)
- [Sandbox & Testing Guide](https://paymos.io/docs/testing)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [Terms of Service](https://paymos.io/terms)
- [Privacy Policy](https://paymos.io/privacy)

## Support & Maintainers

- Security reports: **security@paymos.io** (see [SECURITY.md](SECURITY.md))
- Support: **support@paymos.io**
- Maintained by **Paymos Labs** (`Alex Volkov <alex@paymos.io>`)

## License

MIT License — see [LICENSE](LICENSE).
