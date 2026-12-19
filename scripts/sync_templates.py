#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate or verify GitLab CI/CD component templates from canonical scripts/paymos_ci.py.

Usage:
  python3 scripts/sync_templates.py          # Render templates/*/template.yml
  python3 scripts/sync_templates.py --check  # Fail non-zero if any template is out of sync
"""

from __future__ import annotations

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE_SCRIPT = REPO_ROOT / "scripts" / "paymos_ci.py"
HEREDOC_MARKER = "__PAYMOS_CI_EOF__"

VERIFY_WEBHOOK_HEADER = """\
spec:
  description: "Offline Paymos X-Webhook-Signature HMAC-SHA256 verification with secret rotation and replay protection (https://paymos.io/docs/webhooks/verify)."
  inputs:
    stage:
      type: string
      default: test
      regex: '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'
      description: "CI stage in which the Paymos webhook verification job runs."
    job_name:
      type: string
      default: paymos-verify-webhook
      regex: '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'
      description: "Name of the generated GitLab CI job."
    image:
      type: string
      default: python:3.12-slim
      regex: '^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$'
      description: "Container image providing Python 3.10 or later."
    payload_file:
      type: string
      regex: '^[A-Za-z0-9._/@+-][A-Za-z0-9._/@+ -]{0,254}$'
      description: "Path to the raw UTF-8 Paymos webhook payload file (regular file only)."
    signature_header:
      type: string
      default: ""
      regex: '^$|^t=[1-9][0-9]*(,v[1-9][0-9]*=[0-9a-f]+)+$'
      description: "Optional literal X-Webhook-Signature value for static fixtures (overrides signature_header_env when set)."
    signature_header_env:
      type: string
      default: PAYMOS_WEBHOOK_SIGNATURE
      regex: '^[A-Za-z_][A-Za-z0-9_]{0,127}$'
      description: "CI/CD variable name holding the X-Webhook-Signature header value; see https://paymos.io/docs/webhooks/verify for format details."
    webhook_secret_env:
      type: string
      default: PAYMOS_WEBHOOK_SECRET
      regex: '^[A-Za-z_][A-Za-z0-9_]{0,127}$'
      description: "CI/CD variable name holding the active Paymos webhook signing secret (whsec_*)."
    previous_secret_env:
      type: string
      default: ""
      regex: '^$|^[A-Za-z_][A-Za-z0-9_]{0,127}$'
      description: "Optional CI/CD variable name holding the previous webhook signing secret during key rotation."
    tolerance_seconds:
      type: number
      default: 300
      description: "Replay protection window in seconds (0-86400)."
    ignore_timestamp:
      type: boolean
      default: false
      description: "Disable timestamp age validation for static committed fixtures only."
    expected_event_type:
      type: string
      default: ""
      regex: '^$|^[a-z0-9._-]{1,64}$'
      description: "Optional assertion matching one of the 18 canonical Paymos webhook event types documented at https://paymos.io/docs/webhooks for all events."
    require_canonical_event_type:
      type: boolean
      default: true
      description: "Reject payloads whose event_type is not one of the 18 canonical Paymos webhook events."
    max_body_bytes:
      type: number
      default: 1048576
      description: "Maximum raw payload file size in bytes (1-2097152)."
    json_output:
      type: boolean
      default: false
      description: "Emit a scrubbed machine-readable JSON summary to stdout."
---
"$[[ inputs.job_name ]]":
  stage: "$[[ inputs.stage ]]"
  image: "$[[ inputs.image ]]"
  variables:
    PAYMOS_CI_ACTION: "verify-webhook"
    PAYMOS_CI_PAYLOAD_FILE: "$[[ inputs.payload_file ]]"
    PAYMOS_CI_SIGNATURE_HEADER: "$[[ inputs.signature_header ]]"
    PAYMOS_CI_SIGNATURE_HEADER_ENV: "$[[ inputs.signature_header_env ]]"
    PAYMOS_CI_WEBHOOK_SECRET_ENV: "$[[ inputs.webhook_secret_env ]]"
    PAYMOS_CI_PREVIOUS_SECRET_ENV: "$[[ inputs.previous_secret_env ]]"
    PAYMOS_CI_TOLERANCE_SECONDS: "$[[ inputs.tolerance_seconds ]]"
    PAYMOS_CI_IGNORE_TIMESTAMP: "$[[ inputs.ignore_timestamp ]]"
    PAYMOS_CI_EXPECTED_EVENT_TYPE: "$[[ inputs.expected_event_type ]]"
    PAYMOS_CI_REQUIRE_CANONICAL_EVENT_TYPE: "$[[ inputs.require_canonical_event_type ]]"
    PAYMOS_CI_MAX_BODY_BYTES: "$[[ inputs.max_body_bytes ]]"
    PAYMOS_CI_JSON_OUTPUT: "$[[ inputs.json_output ]]"
  script:
    - |
"""

CHECK_TIME_HEADER = """\
spec:
  description: "Signed GET /v1/time connectivity, credential check, and runner clock-skew verification against https://api.paymos.io (https://paymos.io/docs/overview)."
  inputs:
    stage:
      type: string
      default: test
      regex: '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'
      description: "CI stage in which the Paymos connectivity and clock-skew job runs for https://paymos.io integrations."
    job_name:
      type: string
      default: paymos-check-time
      regex: '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'
      description: "Name of the generated GitLab CI job."
    image:
      type: string
      default: python:3.12-slim
      regex: '^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$'
      description: "Container image providing Python 3.10 or later."
    api_key_env:
      type: string
      default: PAYMOS_API_KEY
      regex: '^[A-Za-z_][A-Za-z0-9_]{0,127}$'
      description: "CI/CD variable name holding a Paymos API key (pk_test_*, pk_live_*, rk_test_*, or rk_live_*); see https://paymos.io/docs/overview for credential setup."
    api_secret_env:
      type: string
      default: PAYMOS_API_SECRET
      regex: '^[A-Za-z_][A-Za-z0-9_]{0,127}$'
      description: "CI/CD variable name holding the matching Paymos API secret (sk_test_* or sk_live_*)."
    require_auth:
      type: boolean
      default: true
      description: "Require Paymos credentials and sign GET /v1/time with canonical HMAC-SHA256 headers."
    verify_credentials:
      type: boolean
      default: true
      description: "When authenticated, also execute a signed read-only probe (GET /v1/invoices?limit=1 or GET /v1/balances) to verify credentials."
    max_clock_skew_seconds:
      type: number
      default: 60
      description: "Maximum tolerated absolute clock skew between CI runner and https://api.paymos.io in seconds (0-3600)."
    timeout_seconds:
      type: number
      default: 15
      description: "Per-request HTTP socket timeout in seconds (1-120)."
    json_output:
      type: boolean
      default: false
      description: "Emit a scrubbed machine-readable JSON summary to stdout."
---
"$[[ inputs.job_name ]]":
  stage: "$[[ inputs.stage ]]"
  image: "$[[ inputs.image ]]"
  variables:
    PAYMOS_CI_ACTION: "check-time"
    PAYMOS_CI_API_KEY_ENV: "$[[ inputs.api_key_env ]]"
    PAYMOS_CI_API_SECRET_ENV: "$[[ inputs.api_secret_env ]]"
    PAYMOS_CI_REQUIRE_AUTH: "$[[ inputs.require_auth ]]"
    PAYMOS_CI_VERIFY_CREDENTIALS: "$[[ inputs.verify_credentials ]]"
    PAYMOS_CI_MAX_CLOCK_SKEW_SECONDS: "$[[ inputs.max_clock_skew_seconds ]]"
    PAYMOS_CI_TIMEOUT_SECONDS: "$[[ inputs.timeout_seconds ]]"
    PAYMOS_CI_JSON_OUTPUT: "$[[ inputs.json_output ]]"
  script:
    - |
"""

SANDBOX_SMOKE_HEADER = """\
spec:
  description: "End-to-end Paymos Sandbox invoice smoke check on https://api.paymos.io with fail-closed pk_test_* guard (https://paymos.io/docs/testing)."
  inputs:
    stage:
      type: string
      default: test
      regex: '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'
      description: "CI stage in which the Paymos Sandbox smoke check job runs."
    job_name:
      type: string
      default: paymos-sandbox-smoke
      regex: '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'
      description: "Name of the generated GitLab CI job."
    image:
      type: string
      default: python:3.12-slim
      regex: '^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$'
      description: "Container image providing Python 3.10 or later."
    api_key_env:
      type: string
      default: PAYMOS_API_KEY
      regex: '^[A-Za-z_][A-Za-z0-9_]{0,127}$'
      description: "CI/CD variable name holding a Paymos Sandbox Payment key (MUST start with pk_test_; live and payout keys are refused)."
    api_secret_env:
      type: string
      default: PAYMOS_API_SECRET
      regex: '^[A-Za-z_][A-Za-z0-9_]{0,127}$'
      description: "CI/CD variable name holding a Paymos Sandbox API secret (MUST start with sk_test_)."
    project_id:
      type: string
      default: ""
      regex: '^$|^prj_[A-Za-z0-9_-]{1,64}$'
      description: "Optional literal Paymos Sandbox project ID (prj_*). Falls back to project_id_env when omitted."
    project_id_env:
      type: string
      default: PAYMOS_PROJECT_ID
      regex: '^[A-Za-z_][A-Za-z0-9_]{0,127}$'
      description: "CI/CD variable name holding the Paymos Sandbox project ID (prj_*)."
    amount:
      type: string
      default: "10.00"
      regex: '^(?:0|[1-9][0-9]{0,11})(?:\\.[0-9]{1,6})?$'
      description: "Positive decimal string invoice amount matching the currency's minor-unit precision."
    currency:
      type: string
      default: USD
      regex: '^[A-Za-z0-9]{3,4}$'
      description: "Any of the 45 supported ISO 4217 fiat currencies or 5 settlement assets (USDT, USDC, USD1, DAI, XAUT); see https://paymos.io/docs/supported-currencies for the full list."
    token:
      type: string
      default: ""
      regex: '^$|^(?:USDT|USDC|USD1|DAI|XAUT|usdt|usdc|usd1|dai|xaut)$'
      description: "Optional settlement asset (USDT, USDC, USD1, DAI, or XAUT) for confirm-payment before simulation."
    network:
      type: string
      default: ""
      regex: '^$|^[A-Za-z0-9]{2,16}$'
      description: "Optional deposit network (one of the 13 Paymos deposit networks, e.g. TRC20, ERC20, TON, SOL)."
    external_order_id:
      type: string
      default: ""
      regex: '^$|^[A-Za-z0-9._:-]{1,128}$'
      description: "Optional custom external_order_id (auto-generated from CI_JOB_ID if omitted)."
    simulate_payment:
      type: boolean
      default: false
      description: "Confirm payment (if awaiting_client) and call POST /v1/sandbox/invoices/{id}/simulate-payment as described in https://paymos.io/docs/testing guide."
    simulate_stage:
      type: string
      default: paid
      options:
        - paid
        - overpaid
        - underpay
        - cancel
      description: "Sandbox simulation stage when simulate_payment is true."
    timeout_seconds:
      type: number
      default: 15
      description: "Per-request HTTP socket timeout in seconds (1-120)."
    json_output:
      type: boolean
      default: false
      description: "Emit a scrubbed machine-readable JSON summary to stdout."
---
"$[[ inputs.job_name ]]":
  stage: "$[[ inputs.stage ]]"
  image: "$[[ inputs.image ]]"
  variables:
    PAYMOS_CI_ACTION: "sandbox-smoke"
    PAYMOS_CI_API_KEY_ENV: "$[[ inputs.api_key_env ]]"
    PAYMOS_CI_API_SECRET_ENV: "$[[ inputs.api_secret_env ]]"
    PAYMOS_CI_PROJECT_ID: "$[[ inputs.project_id ]]"
    PAYMOS_CI_PROJECT_ID_ENV: "$[[ inputs.project_id_env ]]"
    PAYMOS_CI_AMOUNT: "$[[ inputs.amount ]]"
    PAYMOS_CI_CURRENCY: "$[[ inputs.currency ]]"
    PAYMOS_CI_TOKEN: "$[[ inputs.token ]]"
    PAYMOS_CI_NETWORK: "$[[ inputs.network ]]"
    PAYMOS_CI_EXTERNAL_ORDER_ID: "$[[ inputs.external_order_id ]]"
    PAYMOS_CI_SIMULATE_PAYMENT: "$[[ inputs.simulate_payment ]]"
    PAYMOS_CI_SIMULATE_STAGE: "$[[ inputs.simulate_stage ]]"
    PAYMOS_CI_TIMEOUT_SECONDS: "$[[ inputs.timeout_seconds ]]"
    PAYMOS_CI_JSON_OUTPUT: "$[[ inputs.json_output ]]"
  script:
    - |
"""

TEMPLATES: tuple[tuple[Path, str], ...] = (
    (REPO_ROOT / "templates" / "verify-webhook" / "template.yml", VERIFY_WEBHOOK_HEADER),
    (REPO_ROOT / "templates" / "check-time" / "template.yml", CHECK_TIME_HEADER),
    (REPO_ROOT / "templates" / "sandbox-smoke" / "template.yml", SANDBOX_SMOKE_HEADER),
)


def render_template(header: str, script_source: str) -> str:
    """Render a self-contained GitLab CI/CD component template embedding script_source verbatim."""
    normalized = script_source.replace("\r\n", "\n")
    if "$[[" in normalized:
        raise ValueError("Source script must not contain GitLab interpolation tokens ('$[[').")
    if HEREDOC_MARKER in normalized:
        raise ValueError(f"Source script must not contain heredoc marker {HEREDOC_MARKER!r}.")
    if not normalized.endswith("\n"):
        normalized += "\n"

    indent = "      "
    lines = [f"{indent}python3 -IB - <<'{HEREDOC_MARKER}'"]
    for line in normalized.splitlines():
        lines.append(f"{indent}{line}" if line else "")
    lines.append(f"{indent}{HEREDOC_MARKER}")
    return header + "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    check_only = "--check" in args
    source_text = SOURCE_SCRIPT.read_text(encoding="utf-8").replace("\r\n", "\n")

    drifted: list[str] = []
    for target_path, header in TEMPLATES:
        expected = render_template(header, source_text)
        if check_only:
            if not target_path.is_file():
                drifted.append(str(target_path.relative_to(REPO_ROOT)))
                continue
            actual = target_path.read_text(encoding="utf-8").replace("\r\n", "\n")
            if actual != expected:
                drifted.append(str(target_path.relative_to(REPO_ROOT)))
        else:
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_text(expected, encoding="utf-8", newline="\n")

    if check_only:
        if drifted:
            sys.stderr.write("Out-of-sync templates: " + ", ".join(drifted) + "\n")
            return 1
        sys.stdout.write("All 3 GitLab CI/CD component templates match scripts/paymos_ci.py.\n")
    else:
        sys.stdout.write("Rendered 3 GitLab CI/CD component templates from scripts/paymos_ci.py.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
