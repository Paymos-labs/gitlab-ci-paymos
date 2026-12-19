# SPDX-License-Identifier: MIT
"""Comprehensive test suite for Paymos GitLab CI/CD Components (paymos-ci v1.0.0).

Covers:
  - All 20/20 canonical vectors from tests/fixtures/contract.json
  - RFC 9457 Problem Details parsing and safe error formatting
  - GitLab CI/CD Component YAML structure (spec.inputs + --- + job), RE2 regex
    input validation, zero shell interpolation, and exact embedded script parity
  - Real subprocess execution of scripts extracted directly from templates/*/template.yml
  - Fail-closed Sandbox guard (pk_test_* + sk_test_* only; live/payout/widget refused)
  - Signed GET /v1/time connectivity, credential probing, and clock-skew detection
  - Real HTTP server 301/302/307/308 redirect refusal, origin pinning, retries, size cap
  - Secret redaction (raw, unicode-escaped, percent-encoded, base64, headers)
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
from typing import Any
from urllib.parse import quote

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import paymos_ci  # noqa: E402
import sync_templates  # noqa: E402

CONTRACT_PATH = Path(__file__).resolve().parent / "fixtures" / "contract.json"
CONTRACT = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
TON_VECTORS = CONTRACT["vectors"]["ton_webhooks"]["vectors"]

TEMPLATE_SPECS = (
    ("verify-webhook", REPO_ROOT / "templates" / "verify-webhook" / "template.yml"),
    ("check-time", REPO_ROOT / "templates" / "check-time" / "template.yml"),
    ("sandbox-smoke", REPO_ROOT / "templates" / "sandbox-smoke" / "template.yml"),
)

# Synthetic credentials assembled via concatenation so secret scanners never flag test fixtures.
SYNTH_LIVE_PK = "pk_" + "live_" + "ci_synthetic_key_01"
SYNTH_LIVE_SK = "sk_" + "live_" + "ci_synthetic_secret_01"
SYNTH_LIVE_RK = "rk_" + "live_" + "ci_synthetic_payout_01"
SYNTH_TEST_PK = "pk_" + "test_" + "ci_synthetic_key_01"
SYNTH_TEST_SK = "sk_" + "test_" + "ci_synthetic_secret_01"
SYNTH_TEST_RK = "rk_" + "test_" + "ci_synthetic_payout_01"
SYNTH_WIDGET_KEY = "wgt_" + "test_" + "ci_synthetic_widget_01"


def _extract_embedded_python(template_path: Path) -> str:
    """Parse a component template with PyYAML and extract the heredoc Python body."""
    docs = list(yaml.safe_load_all(template_path.read_text(encoding="utf-8")))
    assert len(docs) == 2
    job_doc = docs[1]
    assert len(job_doc) == 1
    job = next(iter(job_doc.values()))
    scripts = job["script"]
    assert isinstance(scripts, list) and len(scripts) == 1
    block = scripts[0]
    lines = block.splitlines()
    assert lines[0] == "python3 -IB - <<'__PAYMOS_CI_EOF__'"
    assert lines[-1] == "__PAYMOS_CI_EOF__"
    return "\n".join(lines[1:-1]) + "\n"


def _interpolate_gitlab_inputs(raw_text: str, values: dict[str, Any]) -> str:
    """Simulate GitLab CI/CD component $[[ inputs.<name> ]] substitution."""
    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        val = values[name]
        if isinstance(val, bool):
            return "true" if val else "false"
        return str(val)

    return re.sub(r"\$\[\[\s*inputs\.([A-Za-z0-9_]+)\s*\]\]", _replace, raw_text)


# ---------------------------------------------------------------------------
# 1. Canonical inventory & all 20/20 contract.json conformance vectors
# ---------------------------------------------------------------------------


def test_canonical_paymos_inventory() -> None:
    assert paymos_ci.API_BASE_URL == "https://api.paymos.io"
    assert paymos_ci.API_BASE_URL == CONTRACT["base_url"]
    assert paymos_ci.CHECKOUT_BASE_URL == "https://checkout.paymos.io/invoice/"
    assert paymos_ci.USER_AGENT.startswith(CONTRACT["user_agent_prefix"])
    assert paymos_ci.USER_AGENT == "paymos-ci/1.0.0"

    # 4 stablecoins (2 dp) + 1 separate gold-backed asset XAUT (6 dp).
    assert paymos_ci.STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert paymos_ci.GOLD_BACKED_ASSETS == ("XAUT",)
    assert len(paymos_ci.CRYPTO_ASSETS) == 5
    for coin in ("USDT", "USDC", "USD1", "DAI"):
        assert paymos_ci.is_stablecoin(coin)
        assert paymos_ci.CRYPTO_ASSET_DECIMALS[coin] == 2
    gold = paymos_ci.GOLD_BACKED_ASSETS[0]
    assert paymos_ci.is_stablecoin(gold) is False
    assert paymos_ci.is_gold_backed_asset(gold) is True
    assert paymos_ci.is_crypto_asset(gold) is True
    assert paymos_ci.CRYPTO_ASSET_DECIMALS[gold] == 6

    # 13 mainnet deposit networks / 11 withdrawal networks (NEAR and SUI deposit-only).
    assert len(paymos_ci.DEPOSIT_NETWORKS) == 13
    assert len(paymos_ci.WITHDRAWAL_NETWORKS) == 11
    assert paymos_ci.DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    for net in ("NEAR", "SUI"):
        assert paymos_ci.is_deposit_network(net)
        assert paymos_ci.is_deposit_only_network(net)
        assert not paymos_ci.is_withdrawal_network(net)
    assert paymos_ci.is_withdrawal_network("TRC20")
    assert paymos_ci.is_withdrawal_network("PLASMA")

    # Exact 45 ISO 4217 fiat currencies & minor units.
    assert len(paymos_ci.FIAT_CURRENCIES) == 45
    assert len(set(paymos_ci.FIAT_CURRENCIES)) == 45
    assert set(paymos_ci.FIAT_CURRENCIES) == set(paymos_ci.FIAT_MINOR_UNITS)
    assert len(paymos_ci.SUPPORTED_CURRENCIES) == 50
    assert {k for k, v in paymos_ci.FIAT_MINOR_UNITS.items() if v == 0} == {"JPY", "KRW", "VND", "CLP"}
    assert {k for k, v in paymos_ci.FIAT_MINOR_UNITS.items() if v == 3} == {"BHD", "KWD"}
    assert len({k for k, v in paymos_ci.FIAT_MINOR_UNITS.items() if v == 2}) == 39

    assert paymos_ci.validate_currency_amount("1500", "JPY") == "1500"
    assert paymos_ci.validate_currency_amount("12.345", "KWD") == "12.345"
    assert paymos_ci.validate_currency_amount("49.99", "USD") == "49.99"
    assert paymos_ci.validate_currency_amount("0.012345", "XAUT") == "0.012345"

    with pytest.raises(ValueError, match="zero-decimal"):
        paymos_ci.validate_currency_amount("10.5", "JPY")
    with pytest.raises(ValueError, match="at most 2"):
        paymos_ci.validate_currency_amount("10.123", "USD")
    with pytest.raises(ValueError, match="at most 3"):
        paymos_ci.validate_currency_amount("10.1234", "BHD")
    with pytest.raises(ValueError, match="at most 6"):
        paymos_ci.validate_currency_amount("0.1234567", "XAUT")
    with pytest.raises(ValueError, match="leading zeros"):
        paymos_ci.validate_currency_amount("01.00", "USD")
    with pytest.raises(ValueError, match="greater than zero"):
        paymos_ci.validate_currency_amount("0.00", "USD")

    # 18 canonical webhook events & 9 invoice statuses.
    assert len(paymos_ci.WEBHOOK_EVENTS) == 18
    assert len(set(paymos_ci.WEBHOOK_EVENTS)) == 18
    assert len(paymos_ci.INVOICE_STATUSES) == 9


def test_vector_01_post_signing() -> None:
    vec = CONTRACT["vectors"]["post_signing"]
    signed = paymos_ci.sign_request_headers(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == vec["body_sha256"]
    assert signed.body_hash == "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
    assert signed.signature == vec["signature"]
    assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.authorization == vec["authorization"]
    assert signed.authorization == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.headers["Authorization"] == signed.authorization
    assert signed.headers["X-Request-Timestamp"] == "1700000000"


def test_vector_02_post_empty_body_signing() -> None:
    vec = CONTRACT["vectors"]["post_empty_body_signing"]
    assert paymos_ci.sha256_body_hash("") == ""
    assert paymos_ci.sha256_body_hash(b"") == ""
    assert paymos_ci.sha256_body_hash(None) == ""
    signed = paymos_ci.sign_request_headers(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.string_to_sign.endswith("\n")
    assert signed.signature == vec["signature"]
    assert signed.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.authorization == vec["authorization"]
    assert signed.authorization == "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="


def test_vector_03_get_query_signing() -> None:
    vec = CONTRACT["vectors"]["get_query_signing"]
    query = paymos_ci.build_canonical_query(
        {
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        }
    )
    assert query == vec["query"]
    assert query == "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
    signed = paymos_ci.sign_request_headers(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=query,
        body=vec["body"],
    )
    assert signed.signature == vec["signature"]
    assert signed.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="


def test_vector_04_webhook_dual_v1_rotation() -> None:
    vec = CONTRACT["vectors"]["webhook"]
    assert vec["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    assert paymos_ci.sign_webhook_payload(vec["secret"], vec["timestamp"], vec["raw_body"]) == vec["signature"]

    res = paymos_ci.verify_webhook_signature_detailed(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    assert res.valid is True
    assert res.matched_index == 1
    assert res.matched_secret_index == 0
    assert res.signature_count == 2
    assert res.skew_seconds == 0

    event, _ = paymos_ci.parse_webhook_event(
        vec["raw_body"],
        vec["header"],
        ["whsec_rotated_new_secret", vec["secret"]],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
        require_canonical_event_type=True,
    )
    assert event["event_id"] == "evt_123"
    assert event["event_type"] == "invoice.paid"
    assert event["data"]["invoice_id"] == "inv_123"

    # Replay window exact boundaries (300s allowed, 301s rejected).
    assert paymos_ci.verify_webhook_signature(
        vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=300, now_seconds=vec["now"] + 300
    )
    assert not paymos_ci.verify_webhook_signature(
        vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=300, now_seconds=vec["now"] + 301
    )
    assert paymos_ci.verify_webhook_signature(
        vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=300, now_seconds=vec["now"] - 300
    )
    assert not paymos_ci.verify_webhook_signature(
        vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=300, now_seconds=vec["now"] - 301
    )


@pytest.mark.parametrize("vector", TON_VECTORS, ids=[v["name"] for v in TON_VECTORS])
def test_vectors_05_to_20_ton_webhooks(vector: dict[str, Any]) -> None:
    assert len(TON_VECTORS) == 16
    secret = CONTRACT["vectors"]["ton_webhooks"]["secret"]
    now = CONTRACT["vectors"]["ton_webhooks"]["now"]
    raw_bytes = vector["raw_body"].encode("utf-8")

    assert paymos_ci.verify_webhook_signature(
        raw_bytes, vector["header"], secret, tolerance_seconds=300, now_seconds=now
    )
    event, _ = paymos_ci.parse_webhook_event(
        raw_bytes,
        vector["header"],
        secret,
        tolerance_seconds=300,
        now_seconds=now,
        require_canonical_event_type=True,
    )
    assert event["event_id"] == vector["event_id"]
    assert event["event_type"] == vector["event_type"]
    assert event["version"] == vector["version"]
    for assertion in vector["expect"]:
        node = event["data"]
        for key in assertion["path"]:
            node = node[key]
        assert node == assertion["value"]


def test_problem_details_contract_vectors() -> None:
    flat = paymos_ci.parse_problem_details(json.dumps(CONTRACT["vectors"]["problem_details"]["flat"]), status=409)
    assert flat is not None
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.status == 409

    multi = paymos_ci.parse_problem_details(json.dumps(CONTRACT["vectors"]["problem_details"]["multi"]), status=400)
    assert multi is not None
    assert multi.code == "validation_failed"
    assert multi.status == 400
    assert len(multi.errors) == 1
    assert multi.errors[0]["field"] == "address"
    assert multi.errors[0]["code"] == "field_required"


# ---------------------------------------------------------------------------
# 2. GitLab CI/CD component structure, injection defense & parity tests
# ---------------------------------------------------------------------------


def test_sync_templates_check_passes() -> None:
    assert sync_templates.main(["--check"]) == 0


@pytest.mark.parametrize("name,template_path", TEMPLATE_SPECS)
def test_component_yaml_spec_no_shell_injection_and_exact_parity(name: str, template_path: Path) -> None:
    assert template_path.is_file()
    raw = template_path.read_text(encoding="utf-8")
    assert "\n---\n" in raw, f"{name} must separate spec header and job template with ---"

    docs = list(yaml.safe_load_all(raw))
    assert len(docs) == 2, f"{name} must have exactly 2 YAML documents"

    spec_doc, job_doc = docs
    assert isinstance(spec_doc, dict) and list(spec_doc.keys()) == ["spec"]
    spec_desc = spec_doc["spec"].get("description")
    assert isinstance(spec_desc, str) and 10 <= len(spec_desc.strip()) <= 256
    inputs = spec_doc["spec"]["inputs"]
    assert isinstance(inputs, dict) and len(inputs) >= 8

    # Every input must declare type and description; string inputs must have regex or options.
    defaults: dict[str, Any] = {}
    for input_name, meta in inputs.items():
        assert isinstance(meta, dict)
        input_type = meta.get("type")
        assert input_type in ("string", "number", "boolean"), f"{name}.{input_name} invalid type {input_type}"
        assert isinstance(meta.get("description"), str) and meta["description"].strip()
        if input_type == "string":
            has_regex = isinstance(meta.get("regex"), str) and bool(meta["regex"])
            has_options = isinstance(meta.get("options"), list) and bool(meta["options"])
            assert has_regex or has_options, f"{name}.{input_name} string input must enforce regex or options"
            if has_regex:
                compiled = re.compile(meta["regex"])
                # Verify default (if any) matches its own regex and shell injection fails regex!
                if "default" in meta:
                    assert compiled.fullmatch(meta["default"]) is not None, (
                        f"{name}.{input_name} default {meta['default']!r} fails its own regex"
                    )
                assert compiled.fullmatch("foo; rm -rf /") is None
                assert compiled.fullmatch('foo" && id') is None
                assert compiled.fullmatch("foo\nbar") is None
        if "default" in meta:
            defaults[input_name] = meta["default"]
        else:
            defaults[input_name] = "fixtures/webhook.json"

    assert isinstance(job_doc, dict) and len(job_doc) == 1
    job_key, job_body = next(iter(job_doc.items()))
    assert job_key == "$[[ inputs.job_name ]]"
    assert job_body["stage"] == "$[[ inputs.stage ]]"
    assert job_body["image"] == "$[[ inputs.image ]]"
    assert isinstance(job_body["variables"], dict)
    assert job_body["variables"]["PAYMOS_CI_ACTION"] == name

    # CRITICAL SECURITY INVARIANT: ZERO $[[ inputs.* ]] inside script: (no shell injection).
    scripts = job_body["script"]
    assert isinstance(scripts, list) and len(scripts) == 1
    assert "$[[" not in scripts[0], f"{name} must never interpolate inputs into script:"

    # Every $[[ inputs.X ]] used in the template must be declared in spec.inputs, and vice versa.
    referenced = set(re.findall(r"\$\[\[\s*inputs\.([A-Za-z0-9_]+)\s*\]\]", raw))
    assert referenced == set(inputs.keys())

    # Simulate GitLab interpolation and confirm the rendered job YAML is valid.
    body_only = raw.split("\n---\n", 1)[1]
    rendered_job = yaml.safe_load(_interpolate_gitlab_inputs(body_only, defaults))
    assert isinstance(rendered_job, dict)
    assert defaults["job_name"] in rendered_job
    rendered_vars = rendered_job[defaults["job_name"]]["variables"]
    for v in rendered_vars.values():
        assert isinstance(v, str), "GitLab CI variables must render as strings"

    # Exact byte-for-byte parity between scripts/paymos_ci.py and embedded heredoc script.
    canonical_src = (SCRIPTS_DIR / "paymos_ci.py").read_text(encoding="utf-8").replace("\r\n", "\n")
    extracted_src = _extract_embedded_python(template_path).replace("\r\n", "\n")
    assert extracted_src == canonical_src


def test_gitlab_ci_yml_structure_and_catalog_release_rule() -> None:
    gitlab_ci = yaml.safe_load((REPO_ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"))
    assert isinstance(gitlab_ci, dict)
    assert gitlab_ci["stages"] == ["test", "release"]
    assert gitlab_ci["test-and-validate"]["image"] == "python:3.12-slim"

    # Workflow prevents duplicate branch + MR pipelines.
    wf_rules = gitlab_ci["workflow"]["rules"]
    mr_guard_idx = next(
        i
        for i, r in enumerate(wf_rules)
        if r.get("if") == "$CI_COMMIT_BRANCH && $CI_OPEN_MERGE_REQUESTS" and r.get("when") == "never"
    )
    branch_idx = next(i for i, r in enumerate(wf_rules) if r.get("if") == "$CI_COMMIT_BRANCH")
    assert mr_guard_idx < branch_idx

    # Native component self-test include + sample fixture verification.
    includes = gitlab_ci["include"]
    assert isinstance(includes, list) and len(includes) == 1
    comp = includes[0]
    assert comp["component"] == "$CI_SERVER_FQDN/$CI_PROJECT_PATH/verify-webhook@$CI_COMMIT_SHA"
    comp_inputs = comp["inputs"]
    assert comp_inputs["job_name"] == "self-test-verify-webhook"
    sample_path = REPO_ROOT / comp_inputs["payload_file"]
    assert sample_path.is_file()
    sample_secret = gitlab_ci["self-test-verify-webhook"]["variables"][comp_inputs["webhook_secret_env"]]
    summary = paymos_ci.run_verify_webhook(
        payload_file=str(sample_path),
        signature_header=comp_inputs["signature_header"],
        secrets_tuple=(sample_secret,),
        ignore_timestamp=bool(comp_inputs["ignore_timestamp"]),
        expected_event_type=comp_inputs["expected_event_type"],
    )
    assert summary["ok"] is True
    assert summary["event_id"] == "evt_123"

    # Release job depends on both unit tests and native component self-test, supporting vX.Y.Z and X.Y.Z.
    release_job = gitlab_ci["create-release"]
    assert release_job["stage"] == "release"
    assert set(release_job["needs"]) == {"test-and-validate", "self-test-verify-webhook"}
    assert release_job["release"]["tag_name"] == "$CI_COMMIT_TAG"
    rules = release_job["rules"]
    assert any(r.get("if") == "$CI_COMMIT_TAG =~ /^v?[0-9]+\\.[0-9]+\\.[0-9]+$/" for r in rules)


def test_extracted_template_scripts_execute_standalone_in_subprocess(tmp_path: Path) -> None:
    """Run the EXACT Python source extracted from templates/*/template.yml in python -IB -."""
    # 1. verify-webhook extracted script succeeds on contract vector #4 with previous_secret rotation.
    vec = CONTRACT["vectors"]["webhook"]
    payload_path = tmp_path / "webhook.json"
    payload_path.write_bytes(vec["raw_body"].encode("utf-8"))

    verify_code = _extract_embedded_python(REPO_ROOT / "templates" / "verify-webhook" / "template.yml")
    env_verify = {
        "PATH": os.environ.get("PATH", ""),
        "PAYMOS_CI_ACTION": "verify-webhook",
        "PAYMOS_CI_PAYLOAD_FILE": str(payload_path),
        "PAYMOS_CI_SIGNATURE_HEADER": vec["header"],
        "PAYMOS_CI_WEBHOOK_SECRET_ENV": "PAYMOS_WEBHOOK_SECRET",
        "PAYMOS_CI_PREVIOUS_SECRET_ENV": "PAYMOS_WEBHOOK_SECRET_PREVIOUS",
        "PAYMOS_CI_IGNORE_TIMESTAMP": "true",
        "PAYMOS_CI_EXPECTED_EVENT_TYPE": "invoice.paid",
        "PAYMOS_CI_JSON_OUTPUT": "true",
        "PAYMOS_WEBHOOK_SECRET": "whsec_new_active_key",
        "PAYMOS_WEBHOOK_SECRET_PREVIOUS": vec["secret"],
    }
    proc = subprocess.run(
        [sys.executable, "-IB", "-"],
        input=verify_code,
        text=True,
        capture_output=True,
        env=env_verify,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(proc.stdout)
    assert parsed["ok"] is True
    assert parsed["event_id"] == "evt_123"
    assert parsed["matched_secret_index"] == 1
    assert vec["secret"] not in proc.stdout
    assert "whsec_new_active_key" not in proc.stdout

    # 2. sandbox-smoke extracted script refuses live key fail-closed with RFC 9457 JSON & zero leak.
    smoke_code = _extract_embedded_python(REPO_ROOT / "templates" / "sandbox-smoke" / "template.yml")
    env_smoke = {
        "PATH": os.environ.get("PATH", ""),
        "PAYMOS_CI_ACTION": "sandbox-smoke",
        "PAYMOS_CI_API_KEY_ENV": "PAYMOS_API_KEY",
        "PAYMOS_CI_API_SECRET_ENV": "PAYMOS_API_SECRET",
        "PAYMOS_CI_PROJECT_ID": "prj_demo_01",
        "PAYMOS_CI_JSON_OUTPUT": "true",
        "PAYMOS_API_KEY": SYNTH_LIVE_PK,
        "PAYMOS_API_SECRET": SYNTH_LIVE_SK,
    }
    proc_smoke = subprocess.run(
        [sys.executable, "-IB", "-"],
        input=smoke_code,
        text=True,
        capture_output=True,
        env=env_smoke,
        check=False,
    )
    assert proc_smoke.returncode == 1
    err_json = json.loads(proc_smoke.stderr)
    assert err_json["ok"] is False
    assert err_json["code"] == "live_key_refused"
    assert err_json["type"] == "https://paymos.io/docs/errors/codes#live_key_refused"
    assert SYNTH_LIVE_PK not in proc_smoke.stderr
    assert SYNTH_LIVE_SK not in proc_smoke.stderr

    # 3. check-time extracted script fails cleanly when require_auth=true and credentials missing.
    time_code = _extract_embedded_python(REPO_ROOT / "templates" / "check-time" / "template.yml")
    env_time = {
        "PATH": os.environ.get("PATH", ""),
        "PAYMOS_CI_ACTION": "check-time",
        "PAYMOS_CI_REQUIRE_AUTH": "true",
        "PAYMOS_CI_JSON_OUTPUT": "true",
    }
    proc_time = subprocess.run(
        [sys.executable, "-IB", "-"],
        input=time_code,
        text=True,
        capture_output=True,
        env=env_time,
        check=False,
    )
    assert proc_time.returncode == 2
    err_time = json.loads(proc_time.stderr)
    assert err_time["code"] == "configuration_error"


# ---------------------------------------------------------------------------
# 3. Sandbox smoke fail-closed key guard & end-to-end mocked workflow
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_key,bad_secret,expected_code",
    [
        (SYNTH_LIVE_PK, SYNTH_LIVE_SK, "live_key_refused"),
        (SYNTH_LIVE_PK, SYNTH_TEST_SK, "live_key_refused"),
        (SYNTH_LIVE_RK, SYNTH_LIVE_SK, "payout_key_refused"),
        (SYNTH_TEST_RK, SYNTH_TEST_SK, "payout_key_refused"),
        (SYNTH_WIDGET_KEY, SYNTH_TEST_SK, "widget_key_refused"),
        (SYNTH_TEST_PK, SYNTH_LIVE_SK, "live_secret_refused"),
        ("pk_test_", SYNTH_TEST_SK, "invalid_sandbox_key"),
        (SYNTH_TEST_PK, "sk_test_", "invalid_sandbox_secret"),
        ("invalid_prefix_123", SYNTH_TEST_SK, "invalid_sandbox_key"),
    ],
)
def test_sandbox_smoke_refuses_non_sandbox_keys_before_network(
    bad_key: str, bad_secret: str, expected_code: str
) -> None:
    called = False

    def _never_call(*_args: Any) -> paymos_ci.HttpResponse:
        nonlocal called
        called = True
        raise AssertionError("Transport must never be called for refused credentials")

    exit_code, payload, _ = paymos_ci.execute_ci(
        {
            "PAYMOS_CI_ACTION": "sandbox-smoke",
            "PAYMOS_CI_PROJECT_ID": "prj_sandbox_1",
            "PAYMOS_API_KEY": bad_key,
            "PAYMOS_API_SECRET": bad_secret,
        },
        transport=_never_call,
    )
    assert called is False
    assert exit_code == 1
    assert payload["ok"] is False
    assert payload["code"] == expected_code
    serialized = json.dumps(payload)
    if len(bad_key) > 10:
        assert bad_key not in serialized
    if len(bad_secret) > 10:
        assert bad_secret not in serialized


def test_sandbox_smoke_end_to_end_create_confirm_simulate_and_fetch() -> None:
    calls: list[tuple[str, str, dict[str, str], dict[str, Any] | None]] = []

    def _mock_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
        allow_loopback: bool,
    ) -> paymos_ci.HttpResponse:
        assert url.startswith("https://api.paymos.io/")
        assert headers["Authorization"].startswith(f"HMAC-SHA256 {SYNTH_TEST_PK}:")
        assert headers["X-Request-Timestamp"] == "1700000000"
        parsed_body = json.loads(body.decode("utf-8")) if body else None
        calls.append((method, url, dict(headers), parsed_body))

        if method == "POST" and url.endswith("/v1/invoices"):
            resp_obj = {
                "invoice_id": "inv_sandbox_001",
                "project_id": "prj_sandbox_1",
                "status": "awaiting_client",
                "is_final": False,
                "is_test": True,
                "payment_url": "https://checkout.paymos.io/invoice/inv_sandbox_001",
            }
            return paymos_ci.HttpResponse(201, json.dumps(resp_obj).encode("utf-8"), {})
        if method == "POST" and url.endswith("/v1/invoices/inv_sandbox_001/confirm-payment"):
            assert parsed_body == {"currency": "USDT", "network": "TRC20"}
            resp_obj = {"invoice_id": "inv_sandbox_001", "status": "awaiting_payment", "is_test": True}
            return paymos_ci.HttpResponse(200, json.dumps(resp_obj).encode("utf-8"), {})
        if method == "POST" and url.endswith("/v1/sandbox/invoices/inv_sandbox_001/simulate-payment"):
            assert parsed_body == {"stage": "paid"}
            resp_obj = {"invoice_id": "inv_sandbox_001", "status": "paid", "is_final": True, "is_test": True}
            return paymos_ci.HttpResponse(200, json.dumps(resp_obj).encode("utf-8"), {})
        if method == "GET" and url.endswith("/v1/invoices/inv_sandbox_001"):
            resp_obj = {
                "invoice_id": "inv_sandbox_001",
                "status": "paid",
                "is_final": True,
                "is_test": True,
                "payment_url": "https://checkout.paymos.io/invoice/inv_sandbox_001",
                "payment": {"currency": "USDT", "network": "TRC20"},
            }
            return paymos_ci.HttpResponse(200, json.dumps(resp_obj).encode("utf-8"), {})
        raise AssertionError(f"Unexpected call: {method} {url}")

    exit_code, summary, _ = paymos_ci.execute_ci(
        {
            "PAYMOS_CI_ACTION": "sandbox-smoke",
            "PAYMOS_CI_PROJECT_ID": "prj_sandbox_1",
            "PAYMOS_CI_AMOUNT": "10.00",
            "PAYMOS_CI_CURRENCY": "USD",
            "PAYMOS_CI_TOKEN": "USDT",
            "PAYMOS_CI_NETWORK": "TRC20",
            "PAYMOS_CI_SIMULATE_PAYMENT": "true",
            "PAYMOS_CI_SIMULATE_STAGE": "paid",
            "PAYMOS_API_KEY": SYNTH_TEST_PK,
            "PAYMOS_API_SECRET": SYNTH_TEST_SK,
        },
        transport=_mock_transport,
        clock=lambda: 1700000000.0,
    )
    assert exit_code == 0
    assert summary["ok"] is True
    assert summary["invoice_id"] == "inv_sandbox_001"
    assert summary["status"] == "paid"
    assert summary["is_test"] is True
    assert summary["payment_token"] == "USDT"
    assert summary["payment_network"] == "TRC20"
    assert len(calls) == 4


def test_sandbox_smoke_fails_closed_if_response_missing_is_test_true() -> None:
    def _non_test_transport(*_args: Any) -> paymos_ci.HttpResponse:
        return paymos_ci.HttpResponse(
            201,
            json.dumps({"invoice_id": "inv_bad_01", "status": "awaiting_client", "is_test": False}).encode("utf-8"),
            {},
        )

    exit_code, payload, _ = paymos_ci.execute_ci(
        {
            "PAYMOS_CI_ACTION": "sandbox-smoke",
            "PAYMOS_CI_PROJECT_ID": "prj_sandbox_1",
            "PAYMOS_API_KEY": SYNTH_TEST_PK,
            "PAYMOS_API_SECRET": SYNTH_TEST_SK,
        },
        transport=_non_test_transport,
        clock=lambda: 1700000000.0,
    )
    assert exit_code == 1
    assert payload["code"] == "non_sandbox_invoice"


def test_sandbox_smoke_rejects_tron_alias_and_bad_checkout_url() -> None:
    with pytest.raises(paymos_ci.PaymosConfigurationError, match="TRC20"):
        paymos_ci.run_sandbox_smoke(
            api_key=SYNTH_TEST_PK,
            api_secret=SYNTH_TEST_SK,
            project_id="prj_sandbox_1",
            network="tron",
        )

    for bad_url in (
        "http://checkout.paymos.io/invoice/inv_1",
        "https://evil.example.com/invoice/inv_1",
        "https://checkout.paymos.io.evil.com/invoice/inv_1",
        "https://checkout.paymos.io:8443/invoice/inv_1",
        "https://user@checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io/",
    ):
        with pytest.raises(paymos_ci.PaymosConfigurationError):
            paymos_ci.validate_checkout_url(bad_url)
    assert paymos_ci.validate_checkout_url("https://checkout.paymos.io/invoice/inv_1")
    assert paymos_ci.validate_checkout_url("https://pay.paymos.io/i/inv_1")


@pytest.mark.parametrize("tamper_stage", ["created", "confirm-payment", "simulate-payment", "fetched"])
def test_sandbox_smoke_rejects_tampered_payment_url_at_every_stage(tamper_stage: str) -> None:
    good_url = "https://checkout.paymos.io/invoice/inv_sandbox_009"
    evil_url = "https://evil.example.com/invoice/inv_sandbox_009"

    def _mock_transport(method: str, url: str, *_rest: Any) -> paymos_ci.HttpResponse:
        if method == "POST" and url.endswith("/v1/invoices"):
            return paymos_ci.HttpResponse(
                201,
                json.dumps(
                    {
                        "invoice_id": "inv_sandbox_009",
                        "status": "awaiting_client",
                        "is_test": True,
                        "payment_url": evil_url if tamper_stage == "created" else good_url,
                    }
                ).encode("utf-8"),
                {},
            )
        if method == "POST" and url.endswith("/confirm-payment"):
            return paymos_ci.HttpResponse(
                200,
                json.dumps(
                    {
                        "invoice_id": "inv_sandbox_009",
                        "status": "awaiting_payment",
                        "is_test": True,
                        "payment_url": evil_url if tamper_stage == "confirm-payment" else good_url,
                    }
                ).encode("utf-8"),
                {},
            )
        if method == "POST" and url.endswith("/simulate-payment"):
            return paymos_ci.HttpResponse(
                200,
                json.dumps(
                    {
                        "invoice_id": "inv_sandbox_009",
                        "status": "paid",
                        "is_test": True,
                        "payment_url": evil_url if tamper_stage == "simulate-payment" else good_url,
                    }
                ).encode("utf-8"),
                {},
            )
        if method == "GET" and url.endswith("/v1/invoices/inv_sandbox_009"):
            return paymos_ci.HttpResponse(
                200,
                json.dumps(
                    {
                        "invoice_id": "inv_sandbox_009",
                        "status": "paid",
                        "is_test": True,
                        "payment_url": evil_url if tamper_stage == "fetched" else good_url,
                    }
                ).encode("utf-8"),
                {},
            )
        raise AssertionError(f"Unexpected call: {method} {url}")

    exit_code, payload, _ = paymos_ci.execute_ci(
        {
            "PAYMOS_CI_ACTION": "sandbox-smoke",
            "PAYMOS_CI_PROJECT_ID": "prj_sandbox_1",
            "PAYMOS_CI_SIMULATE_PAYMENT": "true",
            "PAYMOS_CI_SIMULATE_STAGE": "paid",
            "PAYMOS_API_KEY": SYNTH_TEST_PK,
            "PAYMOS_API_SECRET": SYNTH_TEST_SK,
        },
        transport=_mock_transport,
        clock=lambda: 1700000000.0,
    )
    assert exit_code == 1
    assert payload["ok"] is False
    assert payload["code"] == "invalid_checkout_url"


# ---------------------------------------------------------------------------
# 4. Signed check-time, credential probes & clock-skew detection
# ---------------------------------------------------------------------------


def test_check_time_signed_request_and_payment_key_probe() -> None:
    seen: list[tuple[str, str, dict[str, str]]] = []
    expected_time_auth = paymos_ci.sign_request_headers(
        SYNTH_TEST_PK, SYNTH_TEST_SK, 1700000000, "GET", "/v1/time", "", ""
    ).authorization
    expected_inv_auth = paymos_ci.sign_request_headers(
        SYNTH_TEST_PK, SYNTH_TEST_SK, 1700000000, "GET", "/v1/invoices", "?limit=1", ""
    ).authorization

    def _mock_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
        allow_loopback: bool,
    ) -> paymos_ci.HttpResponse:
        seen.append((method, url, dict(headers)))
        if url == "https://api.paymos.io/v1/time":
            assert headers["Authorization"] == expected_time_auth
            assert headers["X-Request-Timestamp"] == "1700000000"
            return paymos_ci.HttpResponse(200, b'{"server_time":1700000005}', {})
        if url == "https://api.paymos.io/v1/invoices?limit=1":
            assert headers["Authorization"] == expected_inv_auth
            return paymos_ci.HttpResponse(200, b'{"items":[]}', {})
        raise AssertionError(f"Unexpected URL: {url}")

    exit_code, summary, _ = paymos_ci.execute_ci(
        {
            "PAYMOS_CI_ACTION": "check-time",
            "PAYMOS_CI_MAX_CLOCK_SKEW_SECONDS": "60",
            "PAYMOS_API_KEY": SYNTH_TEST_PK,
            "PAYMOS_API_SECRET": SYNTH_TEST_SK,
        },
        transport=_mock_transport,
        clock=lambda: 1700000000.0,
    )
    assert exit_code == 0
    assert summary["ok"] is True
    assert summary["signed_time_request"] is True
    assert summary["skew_seconds"] == 5
    assert summary["credential_probe"]["verified"] is True
    assert summary["credential_probe"]["key_type"] == "payment"
    assert summary["credential_probe"]["endpoint"] == "GET /v1/invoices?limit=1"
    assert len(seen) == 2


def test_check_time_payout_key_probes_balances() -> None:
    urls: list[str] = []

    def _mock_transport(
        method: str, url: str, headers: dict[str, str], *_rest: Any
    ) -> paymos_ci.HttpResponse:
        urls.append(url)
        if url.endswith("/v1/time"):
            return paymos_ci.HttpResponse(200, b'{"server_time":1700000000}', {})
        if url.endswith("/v1/balances"):
            return paymos_ci.HttpResponse(200, b"[]", {})
        raise AssertionError(f"Unexpected URL: {url}")

    summary = paymos_ci.run_check_time(
        api_key=SYNTH_TEST_RK,
        api_secret=SYNTH_TEST_SK,
        transport=_mock_transport,
        clock=lambda: 1700000000.0,
    )
    assert urls == ["https://api.paymos.io/v1/time", "https://api.paymos.io/v1/balances"]
    assert summary["credential_probe"]["key_type"] == "payout"
    assert summary["credential_probe"]["endpoint"] == "GET /v1/balances"


def test_check_time_detects_positive_and_negative_clock_skew() -> None:
    def _skewed_transport(*_args: Any) -> paymos_ci.HttpResponse:
        return paymos_ci.HttpResponse(200, b'{"server_time":1700000125}', {})

    # Runner 125s behind server (> 60s max).
    exit_code, payload, _ = paymos_ci.execute_ci(
        {
            "PAYMOS_CI_ACTION": "check-time",
            "PAYMOS_CI_MAX_CLOCK_SKEW_SECONDS": "60",
            "PAYMOS_API_KEY": SYNTH_TEST_PK,
            "PAYMOS_API_SECRET": SYNTH_TEST_SK,
        },
        transport=_skewed_transport,
        clock=lambda: 1700000000.0,
    )
    assert exit_code == 1
    assert payload["ok"] is False
    assert payload["code"] == "clock_skew_exceeded"
    assert "125s" in payload["detail"]

    # Runner 125s ahead of server (> 60s max).
    exit_code_ahead, payload_ahead, _ = paymos_ci.execute_ci(
        {
            "PAYMOS_CI_ACTION": "check-time",
            "PAYMOS_CI_REQUIRE_AUTH": "false",
            "PAYMOS_CI_MAX_CLOCK_SKEW_SECONDS": "60",
        },
        transport=_skewed_transport,
        clock=lambda: 1700000250.0,
    )
    assert exit_code_ahead == 1
    assert payload_ahead["code"] == "clock_skew_exceeded"


def test_check_time_measures_per_attempt_ignoring_retry_backoff() -> None:
    now = [1700000000.0]
    calls = [0]

    def _clock() -> float:
        return now[0]

    def _sleep(delay: float) -> None:
        now[0] += delay

    def _retry_transport(method: str, url: str, *_rest: Any) -> paymos_ci.HttpResponse:
        calls[0] += 1
        if calls[0] == 1:
            now[0] += 0.010
            return paymos_ci.HttpResponse(503, b"{}", {"Retry-After": "10"})
        now[0] += 0.040
        return paymos_ci.HttpResponse(
            200, json.dumps({"server_time": int(round(now[0]))}).encode("utf-8"), {}
        )

    summary = paymos_ci.run_check_time(
        require_auth=False,
        verify_credentials=False,
        max_clock_skew_seconds=2,
        transport=_retry_transport,
        clock=_clock,
        sleep=_sleep,
    )
    assert calls[0] == 2
    assert summary["ok"] is True
    assert summary["skew_seconds"] == 0
    assert summary["rtt_ms"] == 40


def test_check_time_invalid_credentials_rfc9457_and_redaction() -> None:
    def _auth_fail_transport(method: str, url: str, *_rest: Any) -> paymos_ci.HttpResponse:
        if url.endswith("/v1/time"):
            return paymos_ci.HttpResponse(200, b'{"server_time":1700000000}', {})
        problem = {
            "type": "https://paymos.io/docs/errors/codes#invalid_signature",
            "title": "Unauthorized",
            "status": 401,
            "code": "invalid_signature",
            "detail": f"Bad signature for {SYNTH_TEST_PK} / {SYNTH_TEST_SK}",
        }
        return paymos_ci.HttpResponse(401, json.dumps(problem).encode("utf-8"), {})

    exit_code, payload, _ = paymos_ci.execute_ci(
        {
            "PAYMOS_CI_ACTION": "check-time",
            "PAYMOS_API_KEY": SYNTH_TEST_PK,
            "PAYMOS_API_SECRET": SYNTH_TEST_SK,
        },
        transport=_auth_fail_transport,
        clock=lambda: 1700000000.0,
    )
    assert exit_code == 1
    assert payload["status"] == 401
    assert payload["code"] == "invalid_signature"
    serialized = json.dumps(payload)
    assert SYNTH_TEST_PK not in serialized
    assert SYNTH_TEST_SK not in serialized
    assert "[REDACTED]" in serialized


# ---------------------------------------------------------------------------
# 5. Hardened transport: real HTTP server redirect rejection, origin pin, retries
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status_code", [301, 302, 307, 308])
def test_real_http_server_redirects_are_refused_without_leaking_auth(status_code: int) -> None:
    target_hits = 0

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            nonlocal target_hits
            if self.path == "/v1/time":
                self.send_response(status_code)
                self.send_header("Location", "/leaked-destination")
                self.end_headers()
                return
            target_hits += 1
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = paymos_ci.PaymosClient(
            api_key=SYNTH_TEST_PK,
            api_secret=SYNTH_TEST_SK,
            base_url=f"http://127.0.0.1:{port}",
            max_retries=0,
            _allow_insecure_loopback=True,
        )
        with pytest.raises(paymos_ci.PaymosRedirectError) as exc_info:
            client.request_json("GET", "/v1/time", authenticated=True)
        assert exc_info.value.http_status == status_code
        assert target_hits == 0, "Redirect destination must NEVER be contacted"
    finally:
        server.shutdown()
        server.server_close()


def test_origin_pinning_rejects_non_canonical_urls() -> None:
    assert paymos_ci.normalize_base_url("https://api.paymos.io") == "https://api.paymos.io"
    assert paymos_ci.normalize_base_url("https://api.paymos.io/") == "https://api.paymos.io"
    assert paymos_ci.normalize_base_url("https://api.paymos.io:443") == "https://api.paymos.io"

    for bad_origin in (
        "http://api.paymos.io",
        "https://evil.example.com",
        "https://api.paymos.io.evil.com",
        "https://api.paymos.io:8443",
        "https://api.paymos.io/v1",
        "https://user:pass@api.paymos.io",
        "http://127.0.0.1:8080",
        "https://169.254.169.254",
    ):
        with pytest.raises(paymos_ci.PaymosSecurityError):
            paymos_ci.normalize_base_url(bad_origin)


@pytest.mark.parametrize(
    "blocked_url,allow_loopback",
    [
        ("http://127.0.0.1:8080/v1/time", False),
        ("http://169.254.169.254/latest/meta-data/", False),
        ("file:///etc/passwd", False),
        ("ftp://example.com/resource", False),
        ("data:text/plain,hello", False),
        ("file:///etc/passwd", True),
        ("ftp://example.com/resource", True),
        ("data:text/plain,hello", True),
    ],
)
def test_default_http_transport_rejects_disallowed_schemes(
    blocked_url: str, allow_loopback: bool
) -> None:
    with pytest.raises(paymos_ci.PaymosSecurityError) as exc_info:
        paymos_ci.default_http_transport("GET", blocked_url, {}, None, 5.0, allow_loopback)
    assert exc_info.value.code == "invalid_api_origin"


def test_retry_policy_matches_contract() -> None:
    # GET retries on 503 and honors Retry-After; POST retries on 429 ONLY (never 500).
    slept: list[float] = []
    attempts = {"get": 0, "post_500": 0, "post_429": 0}

    def _transport(method: str, url: str, *_rest: Any) -> paymos_ci.HttpResponse:
        if method == "GET":
            attempts["get"] += 1
            if attempts["get"] == 1:
                return paymos_ci.HttpResponse(503, b"{}", {"Retry-After": "1"})
            return paymos_ci.HttpResponse(200, b'{"server_time":1700000000}', {})
        if url.endswith("/v1/invoices"):
            attempts["post_500"] += 1
            return paymos_ci.HttpResponse(500, b'{"code":"server_error","detail":"boom"}', {})
        attempts["post_429"] += 1
        if attempts["post_429"] == 1:
            return paymos_ci.HttpResponse(429, b"{}", {"Retry-After": "0"})
        return paymos_ci.HttpResponse(200, b'{"ok":true}', {})

    client = paymos_ci.PaymosClient(
        api_key=SYNTH_TEST_PK,
        api_secret=SYNTH_TEST_SK,
        transport=_transport,
        sleep=slept.append,
        clock=lambda: 1700000000.0,
    )
    assert client.request_json("GET", "/v1/time") == {"server_time": 1700000000}
    assert attempts["get"] == 2
    assert slept[0] == 1.0

    with pytest.raises(paymos_ci.PaymosApiError):
        client.request_json("POST", "/v1/invoices", payload={"amount": "10.00"})
    assert attempts["post_500"] == 1  # POST must NOT retry on 500.

    assert client.request_json("POST", "/v1/invoices/inv_1/cancel") == {"ok": True}
    assert attempts["post_429"] == 2  # POST DOES retry on 429.


# ---------------------------------------------------------------------------
# 6. Secret redaction, RFC 9457 internal error containment & webhook edge cases
# ---------------------------------------------------------------------------


def test_secret_redaction_covers_obfuscated_encodings_and_headers() -> None:
    custom_secret = "whsec_super_secret_token_999"
    json_u_escaped = "\\u0077hsec_super_secret_token_999"
    pct_encoded = quote(custom_secret, safe="")
    b64_encoded = "d2hzZWNfc3VwZXJfc2VjcmV0X3Rva2VuXzk5OQ=="
    raw_text = (
        f"raw={custom_secret} json={json_u_escaped} pct={pct_encoded} b64={b64_encoded} "
        f"auth=HMAC-SHA256 {SYNTH_LIVE_PK}:YWJjZGVmZ2hpamtsbW5vcA== "
        f"bare_widget=wgt_bare_token_xyz123 "
        f"sig=X-Webhook-Signature: t=1700000000,v1={'a' * 64} \x1b[31mred\x1b[0m"
    )
    redacted = paymos_ci.redact_secrets(raw_text, [custom_secret, SYNTH_LIVE_PK, SYNTH_LIVE_SK])
    for leaked in (
        custom_secret,
        json_u_escaped,
        pct_encoded,
        b64_encoded,
        SYNTH_LIVE_PK,
        "wgt_bare_token_xyz123",
        "YWJjZGVmZ2hpamtsbW5vcA==",
        "a" * 64,
        "\x1b[31m",
    ):
        assert leaked not in redacted
    assert redacted.count("[REDACTED]") >= 7


def test_unexpected_exception_never_leaks_raw_message_or_secrets() -> None:
    def _exploding_transport(*_args: Any) -> paymos_ci.HttpResponse:
        raise RuntimeError(f"raw internal crash leaking {SYNTH_TEST_SK}")

    exit_code, payload, _ = paymos_ci.execute_ci(
        {
            "PAYMOS_CI_ACTION": "check-time",
            "PAYMOS_API_KEY": SYNTH_TEST_PK,
            "PAYMOS_API_SECRET": SYNTH_TEST_SK,
        },
        transport=_exploding_transport,
    )
    assert exit_code == 1
    assert payload["ok"] is False
    assert payload["code"] == "internal_error"
    assert payload["type"] == "https://paymos.io/docs/errors/codes#internal_error"
    serialized = json.dumps(payload)
    assert "raw internal crash" not in serialized
    assert SYNTH_TEST_SK not in serialized


def test_verify_webhook_hardening_rejects_malformed_inputs(tmp_path: Path) -> None:
    # Directory rejected.
    with pytest.raises(paymos_ci.PaymosWebhookPayloadError, match="regular file"):
        paymos_ci.read_bounded_regular_file(str(tmp_path), 1024)

    # Empty file rejected.
    empty_file = tmp_path / "empty.json"
    empty_file.write_bytes(b"")
    with pytest.raises(paymos_ci.PaymosWebhookPayloadError, match="empty"):
        paymos_ci.read_bounded_regular_file(str(empty_file), 1024)

    # Oversize file rejected.
    big_file = tmp_path / "big.json"
    big_file.write_bytes(b"x" * 2048)
    with pytest.raises(paymos_ci.PaymosWebhookPayloadError, match="exceeds max_body_bytes"):
        paymos_ci.read_bounded_regular_file(str(big_file), 1024)

    # Duplicate keys, prototype pollution, NaN, and deep nesting rejected.
    with pytest.raises(paymos_ci.PaymosWebhookPayloadError, match="Duplicate"):
        paymos_ci.parse_safe_json(b'{"a":1,"a":2}')
    with pytest.raises(paymos_ci.PaymosWebhookPayloadError, match="Forbidden"):
        paymos_ci.parse_safe_json(b'{"__proto__":{}}')
    with pytest.raises(paymos_ci.PaymosWebhookPayloadError, match="Non-standard"):
        paymos_ci.parse_safe_json(b'{"a":NaN}')
    with pytest.raises(paymos_ci.PaymosWebhookPayloadError, match="depth"):
        paymos_ci.parse_safe_json(b"[" * 40 + b"]" * 40)

    # Malformed X-Webhook-Signature headers rejected fail-closed.
    for bad_header in (
        "",
        "v1=" + "a" * 64,
        "t=1700000000",
        "t=1700000000,t=1700000000,v1=" + "a" * 64,
        "t=01700000000,v1=" + "a" * 64,
        "t=1700000000,v1=" + "A" * 64,
        "t=1700000000,v1=deadbeef",
        "t=1700000000,foo=bar,v1=" + "a" * 64,
        "t=1700000000,v1=" + "a" * 64 + "\n",
    ):
        assert paymos_ci.parse_webhook_signature_header(bad_header) is None

    # Plaintext credential passed as env var name is rejected.
    with pytest.raises(paymos_ci.PaymosConfigurationError, match="NAME"):
        paymos_ci.validate_env_var_name("whsec_raw_secret_passed_wrongly", "webhook_secret_env")

    # Non-canonical expected_event_type allowed when require_canonical_event_type=False.
    custom_body = json.dumps(
        {
            "event_id": "evt_custom_1",
            "event_type": "custom.partner.v1",
            "version": 1,
            "occurred_at": 1700000000,
            "data": {"ref": "abc"},
        },
        separators=(",", ":"),
    ).encode("utf-8")
    custom_file = tmp_path / "custom.json"
    custom_file.write_bytes(custom_body)
    custom_sig = f"t=1700000000,v1={paymos_ci.sign_webhook_payload('whsec_custom_01', 1700000000, custom_body)}"
    res = paymos_ci.run_verify_webhook(
        payload_file=str(custom_file),
        signature_header=custom_sig,
        secrets_tuple=("whsec_custom_01",),
        ignore_timestamp=True,
        expected_event_type="custom.partner.v1",
        require_canonical_event_type=False,
    )
    assert res["ok"] is True
    assert res["event_type"] == "custom.partner.v1"

    with pytest.raises(paymos_ci.PaymosConfigurationError, match="18 canonical"):
        paymos_ci.run_verify_webhook(
            payload_file=str(custom_file),
            signature_header=custom_sig,
            secrets_tuple=("whsec_custom_01",),
            ignore_timestamp=True,
            expected_event_type="custom.partner.v1",
            require_canonical_event_type=True,
        )
    with pytest.raises(paymos_ci.PaymosConfigurationError, match="safe non-empty ASCII"):
        paymos_ci.run_verify_webhook(
            payload_file=str(custom_file),
            signature_header=custom_sig,
            secrets_tuple=("whsec_custom_01",),
            ignore_timestamp=True,
            expected_event_type="bad event;id",
            require_canonical_event_type=False,
        )

    # Secrets read in execute_ci(verify-webhook) are registered for redaction even when validation fails.
    ec, err_payload, collected = paymos_ci.execute_ci(
        {
            "PAYMOS_CI_ACTION": "verify-webhook",
            "PAYMOS_CI_PAYLOAD_FILE": str(custom_file),
            "PAYMOS_CI_SIGNATURE_HEADER": custom_sig,
            "PAYMOS_CI_WEBHOOK_SECRET_ENV": "WSEC_A",
            "PAYMOS_CI_PREVIOUS_SECRET_ENV": "WSEC_B",
            "WSEC_A": "whsec_valid_primary_99",
            "WSEC_B": " whsec_has_leading_space ",
        }
    )
    assert ec == 2
    assert err_payload["code"] == "configuration_error"
    assert "whsec_valid_primary_99" in collected
    assert " whsec_has_leading_space " in collected


def test_invalid_json_output_flag_fails_closed() -> None:
    ec, payload, _ = paymos_ci.execute_ci(
        {
            "PAYMOS_CI_ACTION": "check-time",
            "PAYMOS_CI_JSON_OUTPUT": "maybe",
            "PAYMOS_CI_REQUIRE_AUTH": "false",
        }
    )
    assert ec == 2
    assert payload["ok"] is False
    assert payload["code"] == "configuration_error"

    out = io.StringIO()
    err = io.StringIO()
    rc = paymos_ci.main(
        {
            "PAYMOS_CI_ACTION": "check-time",
            "PAYMOS_CI_JSON_OUTPUT": "maybe",
            "PAYMOS_CI_REQUIRE_AUTH": "false",
        },
        stdout=out,
        stderr=err,
    )
    assert rc == 2
    assert out.getvalue() == ""
    assert "configuration_error" in err.getvalue()


def test_main_cli_human_and_json_output_redact_secrets(tmp_path: Path) -> None:
    out = io.StringIO()
    err = io.StringIO()
    rc = paymos_ci.main(
        {
            "PAYMOS_CI_ACTION": "sandbox-smoke",
            "PAYMOS_CI_PROJECT_ID": "prj_demo_1",
            "PAYMOS_API_KEY": SYNTH_LIVE_PK,
            "PAYMOS_API_SECRET": SYNTH_LIVE_SK,
        },
        stdout=out,
        stderr=err,
    )
    assert rc == 1
    assert out.getvalue() == ""
    err_text = err.getvalue()
    assert "FAIL (sandbox-smoke)" in err_text
    assert "live_key_refused" in err_text
    assert SYNTH_LIVE_PK not in err_text
    assert SYNTH_LIVE_SK not in err_text
