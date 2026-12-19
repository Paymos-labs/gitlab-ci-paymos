#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Zero-dependency Paymos GitLab CI/CD Component runner (Python 3.10+ stdlib only).

Implements three hardened CI/CD actions against the canonical Paymos wire contract:
  - verify-webhook: Offline cryptographic verification of X-Webhook-Signature
                    (t=<unix>,v1=<64-lower-hex>[,v1=...]) with previous_secret
                    rotation, replay-window enforcement, constant-time compare,
                    and zero secret printing.
  - check-time:     Signed GET /v1/time connectivity, credential validation,
                    and CI runner clock-skew check against https://api.paymos.io.
  - sandbox-smoke:  End-to-end Paymos Sandbox invoice smoke check on
                    https://api.paymos.io with fail-closed enforcement that
                    API keys MUST start with pk_test_ (refuses pk_live_/rk_*).

Paymos is a custodial crypto payment processor supporting 4 stablecoins
(USDT, USDC, USD1, DAI) and gold-backed XAUT across 13 mainnet deposit networks
and 11 mainnet withdrawal networks (NEAR and SUI are deposit-only), plus 45
ISO 4217 fiat pricing currencies.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime
import errno
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import ssl
import stat
import sys
import time
from types import MappingProxyType
from typing import Any, NoReturn, Optional, TextIO, Union
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlsplit
from urllib.request import (
    HTTPDefaultErrorHandler,
    HTTPErrorProcessor,
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    OpenerDirector,
    ProxyHandler,
    Request,
)

# ---------------------------------------------------------------------------
# Canonical Paymos wire constants & inventories
# ---------------------------------------------------------------------------

COMPONENT_NAME = "paymos-ci"
COMPONENT_VERSION = "1.0.0"
USER_AGENT = f"{COMPONENT_NAME}/{COMPONENT_VERSION}"

# Single shared API origin for both Production (pk_live_*/rk_live_*) and
# Sandbox (pk_test_*/rk_test_*).
API_BASE_URL = "https://api.paymos.io"
CHECKOUT_BASE_URL = "https://checkout.paymos.io/invoice/"
ERROR_DOCS_BASE_URL = "https://paymos.io/docs/errors/codes"

REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp"
AUTHORIZATION_SCHEME = "HMAC-SHA256"
WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"

# Transport, retry, and streaming bounds.
DEFAULT_TIMEOUT_SECONDS = 15
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 120
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap
DEFAULT_MAX_BODY_BYTES = 1 * 1024 * 1024  # 1 MiB default
MIN_BODY_BYTES = 1
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap
DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_DELAY_SECONDS = 0.150
MAX_RETRY_DELAY_SECONDS = 10.0
MAX_PARSED_RETRY_AFTER_SECONDS = 86_400.0 * 365
_RESPONSE_CHUNK_SIZE = 65_536

# Clock skew and webhook replay bounds.
DEFAULT_MAX_CLOCK_SKEW_SECONDS = 60
MIN_CLOCK_SKEW_SECONDS = 0
MAX_CLOCK_SKEW_SECONDS = 3600

DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
MIN_WEBHOOK_TOLERANCE_SECONDS = 0
MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400
MAX_WEBHOOK_HEADER_LENGTH = 8_192
MAX_WEBHOOK_SEGMENTS = 32
MAX_WEBHOOK_SIGNATURES = 10
MAX_WEBHOOK_SECRETS = 10
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 10_000
MAX_PAYMOS_UNIX_TIMESTAMP = 253_402_300_799

# 4 supported stablecoins (2 invoice decimal places).
STABLECOINS: tuple[str, ...] = ("USDT", "USDC", "USD1", "DAI")

# 1 supported gold-backed asset (6 invoice decimal places) — tracked separately from stablecoins.
GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)

# All 5 supported settlement assets.
CRYPTO_ASSETS: tuple[str, ...] = STABLECOINS + GOLD_BACKED_ASSETS

CRYPTO_ASSET_DECIMALS: Mapping[str, int] = MappingProxyType(
    {
        "USDT": 2,
        "USDC": 2,
        "USD1": 2,
        "DAI": 2,
        "XAUT": 6,
    }
)

# 13 mainnet deposit networks (canonical wire codes; Tron is TRC20).
DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
)

# 11 mainnet withdrawal networks (NEAR and SUI are deposit-only).
WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)

DEPOSIT_ONLY_NETWORKS: tuple[str, ...] = ("NEAR", "SUI")

# Exact 45 ISO 4217 fiat pricing currencies and minor-unit precision:
# 0 decimals (4): JPY, KRW, VND, CLP
# 3 decimals (2): BHD, KWD
# 2 decimals (39): remaining supported fiat currencies
FIAT_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {
        "JPY": 0,
        "KRW": 0,
        "VND": 0,
        "CLP": 0,
        "BHD": 3,
        "KWD": 3,
        "USD": 2,
        "EUR": 2,
        "GBP": 2,
        "CHF": 2,
        "CAD": 2,
        "AUD": 2,
        "NZD": 2,
        "PLN": 2,
        "CZK": 2,
        "DKK": 2,
        "SEK": 2,
        "NOK": 2,
        "HUF": 2,
        "RUB": 2,
        "UAH": 2,
        "GEL": 2,
        "CNY": 2,
        "HKD": 2,
        "INR": 2,
        "IDR": 2,
        "MYR": 2,
        "PHP": 2,
        "THB": 2,
        "PKR": 2,
        "SGD": 2,
        "BRL": 2,
        "MXN": 2,
        "ARS": 2,
        "TRY": 2,
        "AED": 2,
        "ILS": 2,
        "NGN": 2,
        "ZAR": 2,
        "BDT": 2,
        "BMD": 2,
        "LKR": 2,
        "MMK": 2,
        "SAR": 2,
        "TWD": 2,
    }
)

FIAT_CURRENCIES: tuple[str, ...] = (
    "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD", "JPY", "PLN", "CZK",
    "DKK", "SEK", "NOK", "HUF", "RUB", "UAH", "GEL", "CNY", "HKD", "KRW",
    "INR", "IDR", "MYR", "PHP", "THB", "VND", "PKR", "SGD", "BRL", "MXN",
    "ARS", "CLP", "TRY", "AED", "ILS", "NGN", "ZAR", "BDT", "BHD", "BMD",
    "KWD", "LKR", "MMK", "SAR", "TWD",
)

SUPPORTED_CURRENCIES: tuple[str, ...] = CRYPTO_ASSETS + FIAT_CURRENCIES
CURRENCY_DECIMALS: Mapping[str, int] = MappingProxyType(
    {**CRYPTO_ASSET_DECIMALS, **FIAT_MINOR_UNITS}
)

# 9 canonical Paymos invoice statuses.
INVOICE_STATUSES: tuple[str, ...] = (
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
)

# 18 canonical Paymos webhook event types.
INVOICE_WEBHOOK_EVENTS: tuple[str, ...] = (
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
)
WITHDRAWAL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
)
PAYMENT_CHANNEL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.reorged",
    "payment_channel.deposit.confirmed",
)
WEBHOOK_EVENTS: tuple[str, ...] = (
    INVOICE_WEBHOOK_EVENTS + WITHDRAWAL_WEBHOOK_EVENTS + PAYMENT_CHANNEL_WEBHOOK_EVENTS
)

SIMULATE_INVOICE_STAGES: tuple[str, ...] = ("paid", "overpaid", "underpay", "cancel")
EXPECTED_SIMULATED_STATUSES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "paid": ("paid",),
        "overpaid": ("paid_over",),
        "underpay": ("underpaid_waiting", "underpaid"),
        "cancel": ("cancelled",),
    }
)

_STABLECOIN_SET = frozenset(STABLECOINS)
_GOLD_BACKED_SET = frozenset(GOLD_BACKED_ASSETS)
_CRYPTO_ASSET_SET = frozenset(CRYPTO_ASSETS)
_FIAT_CURRENCY_SET = frozenset(FIAT_CURRENCIES)
_SUPPORTED_CURRENCY_SET = frozenset(SUPPORTED_CURRENCIES)
_DEPOSIT_NETWORK_SET = frozenset(DEPOSIT_NETWORKS)
_WITHDRAWAL_NETWORK_SET = frozenset(WITHDRAWAL_NETWORKS)
_DEPOSIT_ONLY_NETWORK_SET = frozenset(DEPOSIT_ONLY_NETWORKS)
_WEBHOOK_EVENT_SET = frozenset(WEBHOOK_EVENTS)
_INVOICE_STATUS_SET = frozenset(INVOICE_STATUSES)
_PROTOTYPE_POLLUTION_KEYS = frozenset({"__proto__", "constructor", "prototype"})

RawBodyInput = Union[bytes, bytearray, memoryview, str]
SecretInput = Union[str, Sequence[str]]

REDACTED = "[REDACTED]"
_MAX_DECODE_PASSES = 6

# Compiled ASCII-safe regexes.
_DECIMAL_PARTS_RE = re.compile(r"^([0-9]+)(?:\.([0-9]+))?$", re.ASCII)
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$", re.ASCII)
_CREDENTIAL_PREFIXES = (
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "sk_live_",
    "sk_test_",
    "whsec_",
    "wgt_",
)
_SECRET_TOKEN_RE = re.compile(
    r"(?:(?:pk|rk|sk)_(?:live|test)_|wgt_|whsec_)[A-Za-z0-9_+/=.~!-]+",
    re.IGNORECASE | re.ASCII,
)
_AUTH_HEADER_TOKEN_RE = re.compile(
    r"(HMAC-SHA256\s+)([^\s,\"'}\];\\]+)",
    re.IGNORECASE | re.ASCII,
)
_WEBHOOK_SIG_HEADER_RE = re.compile(
    r"(?i)\bX-Webhook-Signature\s*[:=]\s*[^\r\n\"']{1,512}",
    re.ASCII,
)
_WEBHOOK_SIG_VALUE_RE = re.compile(
    r"(?i)\bt=[1-9][0-9]{0,18}(?:,\s*v[1-9][0-9]*=[0-9a-f]{16,128})+",
    re.ASCII,
)
_SENSITIVE_HEADER_RE = re.compile(
    r"^(?:authorization|proxy-authorization|cookie|set-cookie|"
    r"x-webhook-signature|x-.*(?:secret|token|key))$",
    re.IGNORECASE | re.ASCII,
)
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_CTRL_SINGLELINE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_VALID_API_KEY_RE = re.compile(r"^[!-9;-~]+$", re.ASCII)
_API_KEY_RE = re.compile(r"^(pk|rk)_(test|live)_[\x21-\x39\x3b-\x7e]+$", re.ASCII)
_WIDGET_KEY_PREFIX_RE = re.compile(r"^wgt_", re.IGNORECASE | re.ASCII)
_API_SECRET_RE = re.compile(r"^sk_(test|live)_[\x21-\x7e]+$", re.ASCII)
_PRINTABLE_ASCII_SECRET_RE = re.compile(r"^[\x21-\x7e]+$", re.ASCII)
_FORBIDDEN_API_KEY_PREFIX_RE = re.compile(r"^(?:sk|whsec|rs|wgt)_", re.IGNORECASE | re.ASCII)
_FORBIDDEN_SECRET_PREFIX_RE = re.compile(r"^(?:pk|rk|whsec|rs|wgt)_", re.IGNORECASE | re.ASCII)
_SK_PREFIX_RE = re.compile(r"^sk_", re.IGNORECASE | re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)
_CANONICAL_NONNEG_INT_RE = re.compile(r"^(?:0|[1-9][0-9]*)$", re.ASCII)
_CANONICAL_POS_INT_RE = re.compile(r"^[1-9][0-9]{0,18}$", re.ASCII)
_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_FUTURE_VERSION_KEY_RE = re.compile(r"^v(?:[2-9][0-9]*|1[0-9]+)$", re.ASCII)
_LOWER_EVEN_HEX_RE = re.compile(r"^(?:[0-9a-f]{2})+$", re.ASCII)
_NON_VISIBLE_ASCII_RE = re.compile(r"[^\x21-\x7e]")
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_PRINTABLE_ASCII_PATH_RE = re.compile(r"^/[\x21-\x7e]*$", re.ASCII)
_ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2e|2f|5c|00|0a|0d|3f|23)", re.IGNORECASE | re.ASCII)
_ENCODED_CONTROL_RE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|7f)", re.IGNORECASE | re.ASCII)
_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)
_INVALID_QUERY_RE = re.compile(r"[\x00-\x1f\x7f\s#]")
_FORBIDDEN_PATH_SEGMENT_CHARS = frozenset("%/\\?#;")
_PROJECT_ID_RE = re.compile(r"^prj_[A-Za-z0-9_-]{1,64}$", re.ASCII)
_INVOICE_ID_RE = re.compile(r"^inv_[A-Za-z0-9_-]{1,64}$", re.ASCII)
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$", re.ASCII)
_DISALLOWED_URL_CHARS_RE = re.compile(r'[\x00-\x20\x7f-\x9f\\<>"\'`]')
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.ASCII)
_CANONICAL_API_BASE_URL_RE = re.compile(r"^https://api\.paymos\.io(?::443)?/?$", re.IGNORECASE | re.ASCII)
_RAW_LOOPBACK_ORIGIN_RE = re.compile(
    r"^https?://(\[::1\]|127\.0\.0\.1|localhost)(?::(\d{1,5}))?/?$",
    re.IGNORECASE | re.ASCII,
)
_SECRET_SNIPPETS = ("sk_live_", "sk_test_", "whsec_", "rk_live_", "rk_test_")
_MAX_URL_LENGTH = 2048
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_NAT64_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.IPv6Network("64:ff9b:1::/48")


# ---------------------------------------------------------------------------
# Currency, network, and status helpers
# ---------------------------------------------------------------------------


def is_stablecoin(currency: str) -> bool:
    """Return True iff currency is one of the 4 Paymos stablecoins (USDT, USDC, USD1, DAI)."""
    return isinstance(currency, str) and currency.strip().upper() in _STABLECOIN_SET


def is_gold_backed_asset(currency: str) -> bool:
    """Return True iff currency is gold-backed XAUT."""
    return isinstance(currency, str) and currency.strip().upper() in _GOLD_BACKED_SET


def is_crypto_asset(currency: str) -> bool:
    """Return True iff currency is one of the 5 supported Paymos settlement assets."""
    return isinstance(currency, str) and currency.strip().upper() in _CRYPTO_ASSET_SET


def is_fiat_currency(currency: str) -> bool:
    """Return True iff currency is one of the 45 supported ISO 4217 fiat currencies."""
    return isinstance(currency, str) and currency.strip().upper() in _FIAT_CURRENCY_SET


def is_supported_currency(currency: str) -> bool:
    """Return True iff currency is one of the 50 supported Paymos invoice currencies."""
    return isinstance(currency, str) and currency.strip().upper() in _SUPPORTED_CURRENCY_SET


def get_currency_decimals(currency: str) -> int:
    """Return exact decimal precision for a supported Paymos fiat or crypto currency."""
    if not isinstance(currency, str):
        raise ValueError("Currency code must be a string.")
    code = currency.strip().upper()
    if code not in CURRENCY_DECIMALS:
        raise ValueError(
            f"Unsupported currency {currency!r}; expected one of Paymos's 45 ISO 4217 "
            "fiat currencies or 5 settlement assets."
        )
    return CURRENCY_DECIMALS[code]


def validate_currency_amount(amount: str, currency: str) -> str:
    """Validate a positive decimal amount string against the currency's exact minor-unit precision."""
    if not isinstance(amount, str) or not amount or amount != amount.strip() or not amount.isascii():
        raise ValueError("Amount must be a non-empty ASCII positive decimal string without whitespace.")
    max_decimals = get_currency_decimals(currency)
    code = currency.strip().upper()
    match = _DECIMAL_PARTS_RE.fullmatch(amount)
    if match is None:
        raise ValueError(
            f"Amount {amount!r} must be a positive decimal string (never negative or scientific notation)."
        )
    int_part, frac_part = match.group(1), match.group(2)
    if (len(int_part) > 1 and int_part.startswith("0")) or len(int_part) > 12:
        raise ValueError("Amount must not contain leading zeros or exceed 12 integer digits.")
    if frac_part is not None:
        if max_decimals == 0:
            raise ValueError(f"{code} is a zero-decimal currency and does not allow fractional digits.")
        if len(frac_part) > max_decimals:
            raise ValueError(f"{code} allows at most {max_decimals} decimal places.")
    if not any(ch in "123456789" for ch in amount):
        raise ValueError("Amount must be strictly greater than zero.")
    try:
        numeric = float(amount)
    except ValueError as exc:
        raise ValueError("Amount must be a valid finite number.") from exc
    if not math.isfinite(numeric) or numeric <= 0:
        raise ValueError("Amount must be a finite positive number.")
    return amount


def is_deposit_network(network: str) -> bool:
    """Return True iff network is one of the 13 canonical Paymos deposit networks."""
    return isinstance(network, str) and network.strip().upper() in _DEPOSIT_NETWORK_SET


def is_withdrawal_network(network: str) -> bool:
    """Return True iff network is one of the 11 canonical Paymos withdrawal networks."""
    return isinstance(network, str) and network.strip().upper() in _WITHDRAWAL_NETWORK_SET


def is_deposit_only_network(network: str) -> bool:
    """Return True iff network is deposit-only (NEAR or SUI)."""
    return isinstance(network, str) and network.strip().upper() in _DEPOSIT_ONLY_NETWORK_SET


def is_webhook_event_type(event_type: str) -> bool:
    """Return True iff event_type is one of the 18 canonical Paymos webhook event types."""
    return isinstance(event_type, str) and event_type.strip() in _WEBHOOK_EVENT_SET


def is_invoice_status(status: str) -> bool:
    """Return True iff status is one of the 9 canonical Paymos invoice statuses."""
    return isinstance(status, str) and status.strip() in _INVOICE_STATUS_SET


# ---------------------------------------------------------------------------
# Linear-time secret redaction & RFC 9457 Problem Details errors
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _MappedDecodeState:
    text: str
    starts: list[int]
    ends: list[int]


def _is_hex_digit(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x46) or (0x61 <= code <= 0x66)


def _is_ascii_word_char(code: int) -> bool:
    return (
        (0x30 <= code <= 0x39)
        or (0x41 <= code <= 0x5A)
        or (0x61 <= code <= 0x7A)
        or code == 0x5F
    )


def _is_printable_ascii(cp: int) -> bool:
    return 0x20 <= cp <= 0x7E


def _is_control_boundary_code_point(cp: int) -> bool:
    return (
        (0x00 <= cp <= 0x1F)
        or cp == 0x7F
        or (0x80 <= cp <= 0x9F)
        or cp in (0x2028, 0x2029)
    )


def _parse_hex_slice(text: str, start: int, length: int) -> int:
    end = start + length
    if start < 0 or end > len(text):
        return -1
    for idx in range(start, end):
        if not _is_hex_digit(ord(text[idx])):
            return -1
    return int(text[start:end], 16)


def _is_secret_start_boundary(text: str, idx: int) -> bool:
    if idx <= 0:
        return True
    prev_code = ord(text[idx - 1])
    if not _is_ascii_word_char(prev_code):
        return True
    if idx >= 2 and ord(text[idx - 2]) == 0x5C and prev_code in (0x6E, 0x72, 0x74, 0x62, 0x66, 0x76, 0x30):
        return True
    if idx >= 3 and ord(text[idx - 3]) == 0x25:
        cp = _parse_hex_slice(text, idx - 2, 2)
        if cp >= 0 and _is_control_boundary_code_point(cp):
            return True
    if idx >= 4 and ord(text[idx - 4]) == 0x5C and ord(text[idx - 3]) == 0x78:
        cp = _parse_hex_slice(text, idx - 2, 2)
        if cp >= 0 and _is_control_boundary_code_point(cp):
            return True
    if idx >= 6 and ord(text[idx - 6]) == 0x5C and ord(text[idx - 5]) == 0x75:
        cp = _parse_hex_slice(text, idx - 4, 4)
        if cp >= 0 and _is_control_boundary_code_point(cp):
            return True
    return False


def _is_secret_end_boundary(text: str, end_idx: int) -> bool:
    if end_idx >= len(text):
        return True
    ch = ord(text[end_idx])
    return not (_is_ascii_word_char(ch) or ch in (0x2B, 0x2F, 0x3D, 0x2D, 0x2E, 0x7E, 0x21))


def _decode_one_pass(state: _MappedDecodeState) -> tuple[_MappedDecodeState, bool]:
    text, starts, ends = state.text, state.starts, state.ends
    length = len(text)
    out_chars: list[str] = []
    out_starts: list[int] = []
    out_ends: list[int] = []
    changed = False
    i = 0

    while i < length:
        ch = ord(text[i])
        if ch == 0x5C:
            j = i
            while j < length and ord(text[j]) == 0x5C:
                j += 1
            if j < length:
                next_ch = ord(text[j])
                run_len = j - i
                decoded_char: Optional[str] = None
                escape_end_idx = -1

                if next_ch == 0x2F:
                    decoded_char = "/"
                    escape_end_idx = j
                elif next_ch == 0x78 and j + 2 < length:
                    cp = _parse_hex_slice(text, j + 1, 2)
                    if cp >= 0 and _is_printable_ascii(cp):
                        decoded_char = chr(cp)
                        escape_end_idx = j + 2
                elif next_ch == 0x75 and j + 2 < length and ord(text[j + 1]) == 0x7B:
                    close_idx = -1
                    for k in range(j + 2, min(length - 1, j + 8) + 1):
                        if ord(text[k]) == 0x7D:
                            close_idx = k
                            break
                    hex_len = close_idx - (j + 2)
                    if close_idx != -1 and 1 <= hex_len <= 6:
                        cp = _parse_hex_slice(text, j + 2, hex_len)
                        if cp >= 0 and _is_printable_ascii(cp):
                            decoded_char = chr(cp)
                            escape_end_idx = close_idx
                elif next_ch == 0x75 and j + 4 < length:
                    cp = _parse_hex_slice(text, j + 1, 4)
                    if cp >= 0 and _is_printable_ascii(cp):
                        decoded_char = chr(cp)
                        escape_end_idx = j + 4

                if decoded_char is not None:
                    if run_len >= 3 and (run_len % 2) == 1:
                        out_chars.append("\\")
                        out_starts.append(starts[i])
                        out_ends.append(ends[j - 2])
                        out_chars.append(decoded_char)
                        out_starts.append(starts[j - 1])
                        out_ends.append(ends[escape_end_idx])
                    else:
                        out_chars.append(decoded_char)
                        out_starts.append(starts[i])
                        out_ends.append(ends[escape_end_idx])
                    changed = True
                    i = escape_end_idx + 1
                    continue

            out_chars.extend("\\" * (j - i))
            out_starts.extend(starts[i:j])
            out_ends.extend(ends[i:j])
            i = j
            continue

        if ch == 0x25 and i + 2 < length:
            cp = _parse_hex_slice(text, i + 1, 2)
            if cp >= 0 and _is_printable_ascii(cp):
                out_chars.append(chr(cp))
                out_starts.append(starts[i])
                out_ends.append(ends[i + 2])
                changed = True
                i += 3
                continue

        out_chars.append(text[i])
        out_starts.append(starts[i])
        out_ends.append(ends[i])
        i += 1

    return _MappedDecodeState("".join(out_chars), out_starts, out_ends), changed


def _build_decoded_states(text: str) -> list[_MappedDecodeState]:
    length = len(text)
    initial = _MappedDecodeState(text, list(range(length)), list(range(1, length + 1)))
    states = [initial]
    if "\\" not in text and "%" not in text:
        return states
    current = initial
    for _ in range(_MAX_DECODE_PASSES):
        next_state, changed = _decode_one_pass(current)
        if not changed:
            break
        current = next_state
        states.append(current)
    return states


def _to_ascii_lower(text: str) -> str:
    out: list[str] = []
    last = 0
    for idx, ch in enumerate(text):
        code = ord(ch)
        if 0x41 <= code <= 0x5A:
            if idx > last:
                out.append(text[last:idx])
            out.append(chr(code + 0x20))
            last = idx + 1
    if last == 0:
        return text
    if last < len(text):
        out.append(text[last:])
    return "".join(out)


def _sort_unique_secrets(secret_values: Sequence[str]) -> list[str]:
    unique = {s for s in secret_values if isinstance(s, str) and len(s) >= 4}
    return sorted(unique, key=len, reverse=True)


def _safe_url_encode(value: str) -> Optional[str]:
    try:
        return quote(value, safe="")
    except UnicodeEncodeError:
        return None


def _collect_substring_spans(
    haystack: str,
    needle: str,
    case_insensitive: bool,
    starts: list[int],
    ends: list[int],
    spans: list[tuple[int, int]],
) -> None:
    needle_len = len(needle)
    hay_len = len(haystack)
    if needle_len == 0 or needle_len > hay_len:
        return
    search_hay = _to_ascii_lower(haystack) if case_insensitive else haystack
    search_needle = _to_ascii_lower(needle) if case_insensitive else needle
    pos = 0
    while pos <= hay_len - needle_len:
        idx = search_hay.find(search_needle, pos)
        if idx == -1:
            break
        end_idx = idx + needle_len - 1
        if 0 <= idx <= end_idx < len(starts) and end_idx < len(ends):
            span_start = starts[idx]
            span_end = ends[end_idx]
            if span_end > span_start >= 0:
                spans.append((span_start, span_end))
        pos = idx + needle_len


def _collect_match_spans_on_state(
    state: _MappedDecodeState,
    original_input: str,
    sorted_secrets: list[str],
    spans: list[tuple[int, int]],
) -> None:
    text, starts, ends = state.text, state.starts, state.ends

    for secret in sorted_secrets:
        _collect_substring_spans(text, secret, False, starts, ends, spans)
        try:
            json_utf8 = json.dumps(secret, ensure_ascii=False)[1:-1]
        except (TypeError, ValueError):
            json_utf8 = secret
        if json_utf8 != secret:
            _collect_substring_spans(text, json_utf8, False, starts, ends, spans)
        try:
            json_ascii = json.dumps(secret, ensure_ascii=True)[1:-1]
        except (TypeError, ValueError):
            json_ascii = secret
        if json_ascii not in (secret, json_utf8):
            _collect_substring_spans(text, json_ascii, True, starts, ends, spans)
        if "/" in secret:
            _collect_substring_spans(text, secret.replace("/", "\\/"), False, starts, ends, spans)
        url_encoded = _safe_url_encode(secret)
        if url_encoded is not None and url_encoded != secret:
            _collect_substring_spans(text, url_encoded, True, starts, ends, spans)
        if len(secret) >= 8:
            b64 = base64.b64encode(secret.encode("utf-8", errors="ignore")).decode("ascii")
            if b64:
                _collect_substring_spans(text, b64, False, starts, ends, spans)

    for match in _AUTH_HEADER_TOKEN_RE.finditer(text):
        token = match.group(2)
        if token and token != REDACTED:
            spans.append((starts[match.start(2)], ends[match.end(2) - 1]))

    for pat in (_WEBHOOK_SIG_HEADER_RE, _WEBHOOK_SIG_VALUE_RE):
        for match in pat.finditer(text):
            if match.start() < match.end():
                spans.append((starts[match.start()], ends[match.end() - 1]))

    orig_len = len(original_input)
    for match in _SECRET_TOKEN_RE.finditer(text):
        m_start = match.start()
        m_end = match.end()
        orig_start = starts[m_start]
        has_escape_boundary = orig_start < orig_len and ord(original_input[orig_start]) in (0x5C, 0x25)
        if (_is_secret_start_boundary(text, m_start) or has_escape_boundary) and _is_secret_end_boundary(
            text, m_end
        ):
            spans.append((orig_start, ends[m_end - 1]))


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    valid = [(s, e) for s, e in spans if s >= 0 and e > s]
    if len(valid) <= 1:
        return valid
    valid.sort(key=lambda item: (item[0], -item[1]))
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))
    return merged


def redact_secrets(value: Any, secret_values: Sequence[str] = ()) -> str:
    """Scrub explicit secrets, Paymos credentials, signatures, and ANSI/control chars in O(N) time."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    text = _ANSI_ESCAPE_RE.sub("", text)
    text = _CTRL_SINGLELINE_RE.sub(" ", text)
    if not text:
        return ""

    sorted_secrets = _sort_unique_secrets(secret_values)
    states = _build_decoded_states(text)
    spans: list[tuple[int, int]] = []
    for state in states:
        _collect_match_spans_on_state(state, text, sorted_secrets, spans)

    if not spans:
        return text

    merged = _merge_spans(spans)
    if not merged:
        return text

    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            parts.append(text[cursor:start])
        parts.append(REDACTED)
        cursor = end
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


def redact_structure(value: Any, secret_values: Sequence[str] = ()) -> Any:
    """Recursively scrub all strings inside a JSON-compatible summary or ProblemDetails payload."""
    if isinstance(value, str):
        return redact_secrets(value, secret_values)
    if isinstance(value, Mapping):
        return {
            (redact_secrets(k, secret_values) if isinstance(k, str) else k): redact_structure(
                v, secret_values
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_structure(item, secret_values) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_structure(item, secret_values) for item in value)
    return value


def sanitize_headers(
    headers: Optional[Mapping[str, str]],
    secret_values: Sequence[str] = (),
) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive headers and secret values redacted."""
    safe: dict[str, str] = {}
    if not headers:
        return safe
    for key, val in headers.items():
        lower_key = _to_ascii_lower(str(key))
        if _SENSITIVE_HEADER_RE.match(lower_key):
            safe[lower_key] = REDACTED
        else:
            safe[redact_secrets(lower_key, secret_values)] = redact_secrets(str(val), secret_values)
    return safe


def reject_json_constant(token: str) -> NoReturn:
    """Reject non-standard JSON numeric constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


@dataclass(frozen=True)
class ProblemDetails:
    """Parsed RFC 9457 Paymos Problem Details object."""

    type: Optional[str] = None
    title: Optional[str] = None
    status: Optional[int] = None
    detail: Optional[str] = None
    code: Optional[str] = None
    field: Optional[str] = None
    trace_id: Optional[str] = None
    errors: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": self.type,
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
            "code": self.code,
            "field": self.field,
            "errors": [dict(item) for item in self.errors],
        }
        if self.trace_id is not None:
            payload["trace_id"] = self.trace_id
        return payload


def parse_problem_details(
    raw_body: str,
    status: Optional[int] = None,
    *,
    secret_values: Sequence[str] = (),
) -> Optional[ProblemDetails]:
    """Parse RFC 9457 Problem Details from an API response body with secret redaction."""
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None
    try:
        parsed = json.loads(raw_body, parse_constant=reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None

    parsed_status = parsed.get("status")
    if status is not None and parsed_status is not None:
        if isinstance(parsed_status, bool) or not isinstance(parsed_status, int) or parsed_status != status:
            return None

    has_marker = any(isinstance(parsed.get(k), str) for k in ("type", "title", "detail", "code")) or isinstance(
        parsed.get("errors"), list
    )
    if not has_marker:
        return None

    safe_errors: list[dict[str, Any]] = []
    raw_errors = parsed.get("errors")
    if isinstance(raw_errors, list):
        for item in raw_errors:
            if not isinstance(item, dict):
                continue
            code = redact_secrets(item["code"], secret_values) if isinstance(item.get("code"), str) else ""
            message = redact_secrets(item["message"], secret_values) if isinstance(item.get("message"), str) else ""
            entry: dict[str, Any] = {"code": code, "message": message}
            if isinstance(item.get("field"), str):
                entry["field"] = redact_secrets(item["field"], secret_values)
            elif item.get("field") is None and "field" in item:
                entry["field"] = None
            if code or message:
                safe_errors.append(entry)

    resolved_status = (
        parsed_status if isinstance(parsed_status, int) and not isinstance(parsed_status, bool) else status
    )
    return ProblemDetails(
        type=redact_secrets(parsed["type"], secret_values) if isinstance(parsed.get("type"), str) else None,
        title=redact_secrets(parsed["title"], secret_values) if isinstance(parsed.get("title"), str) else None,
        status=resolved_status,
        detail=redact_secrets(parsed["detail"], secret_values) if isinstance(parsed.get("detail"), str) else None,
        code=redact_secrets(parsed["code"], secret_values) if isinstance(parsed.get("code"), str) else None,
        field=redact_secrets(parsed["field"], secret_values) if isinstance(parsed.get("field"), str) else None,
        trace_id=(
            redact_secrets(parsed["trace_id"], secret_values) if isinstance(parsed.get("trace_id"), str) else None
        ),
        errors=tuple(safe_errors),
    )


class PaymosCiError(Exception):
    """Base error with RFC 9457 Problem Details representation and automatic secret scrubbing."""

    exit_code: int = 1
    problem_code: str = "paymos_ci_error"
    problem_title: str = "Paymos CI Error"
    http_status: Optional[int] = None

    def __init__(
        self,
        message: str,
        *,
        code: Optional[str] = None,
        exit_code: Optional[int] = None,
        secret_values: Sequence[str] = (),
    ) -> None:
        self.code = redact_secrets(code or self.problem_code, secret_values)
        self.message = redact_secrets(message, secret_values)
        if exit_code is not None:
            self.exit_code = exit_code
        super().__init__(self.message)

    def to_problem_dict(self, secret_values: Sequence[str] = ()) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": f"{ERROR_DOCS_BASE_URL}#{self.code}",
            "title": self.problem_title,
            "code": self.code,
            "detail": self.message,
        }
        if self.http_status is not None:
            payload["status"] = self.http_status
        return redact_structure(payload, secret_values)

    def __str__(self) -> str:
        return self.message


class PaymosConfigurationError(PaymosCiError):
    exit_code = 2
    problem_code = "configuration_error"
    problem_title = "Configuration Error"


class PaymosSecurityError(PaymosCiError):
    exit_code = 1
    problem_code = "security_error"
    problem_title = "Security Policy Violation"


class PaymosRedirectError(PaymosSecurityError):
    problem_code = "redirect_refused"
    problem_title = "HTTP Redirect Refused"

    def __init__(
        self,
        status: int,
        message: str = "",
        *,
        secret_values: Sequence[str] = (),
    ) -> None:
        self.http_status = int(status)
        detail = message or f"HTTP {self.http_status} redirect refused; redirects are disabled."
        super().__init__(detail, code="redirect_refused", secret_values=secret_values)


class PaymosResponseTooLargeError(PaymosCiError):
    problem_code = "response_too_large"
    problem_title = "Response Too Large"


class PaymosClockSkewError(PaymosCiError):
    problem_code = "clock_skew_exceeded"
    problem_title = "CI Runner Clock Skew Exceeded"


class PaymosWebhookSignatureError(PaymosCiError):
    problem_code = "webhook_signature_invalid"
    problem_title = "Webhook Signature Invalid"

    def __init__(
        self,
        code: str,
        message: str,
        *,
        timestamp: Optional[int] = None,
        skew_seconds: Optional[int] = None,
        secret_values: Sequence[str] = (),
    ) -> None:
        self.timestamp = timestamp
        self.skew_seconds = skew_seconds
        super().__init__(message, code=code, secret_values=secret_values)

    def to_problem_dict(self, secret_values: Sequence[str] = ()) -> dict[str, Any]:
        payload = super().to_problem_dict(secret_values)
        if self.timestamp is not None:
            payload["timestamp"] = self.timestamp
        if self.skew_seconds is not None:
            payload["skew_seconds"] = self.skew_seconds
        return payload


class PaymosWebhookPayloadError(PaymosCiError):
    problem_code = "webhook_payload_invalid"
    problem_title = "Webhook Payload Invalid"


class PaymosApiError(PaymosCiError):
    problem_code = "api_error"
    problem_title = "Paymos API Error"

    def __init__(
        self,
        status: int,
        raw_body: str,
        headers: Optional[Mapping[str, str]] = None,
        *,
        secret_values: Sequence[str] = (),
    ) -> None:
        self.http_status = int(status)
        self.headers = sanitize_headers(headers, secret_values)
        self.raw_body = redact_secrets(raw_body if isinstance(raw_body, str) else "", secret_values)
        self.problem = parse_problem_details(
            self.raw_body, status=self.http_status, secret_values=secret_values
        )
        resolved_code = (self.problem.code if self.problem and self.problem.code else None) or f"http_{self.http_status}"
        summary = (
            (self.problem.detail if self.problem else None)
            or (self.problem.title if self.problem else None)
            or resolved_code
        )
        super().__init__(
            f"Paymos API HTTP {self.http_status} ({resolved_code}): {summary}",
            code=resolved_code,
            secret_values=secret_values,
        )

    def to_problem_dict(self, secret_values: Sequence[str] = ()) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": (
                self.problem.type
                if self.problem and self.problem.type
                else f"{ERROR_DOCS_BASE_URL}#{self.code}"
            ),
            "title": (self.problem.title if self.problem and self.problem.title else self.problem_title),
            "status": self.http_status,
            "code": self.code,
            "detail": (self.problem.detail if self.problem and self.problem.detail else self.message),
        }
        if self.problem and self.problem.field is not None:
            payload["field"] = self.problem.field
        if self.problem and self.problem.trace_id is not None:
            payload["trace_id"] = self.problem.trace_id
        if self.problem and self.problem.errors:
            payload["errors"] = [dict(item) for item in self.problem.errors]
        return redact_structure(payload, secret_values)


# ---------------------------------------------------------------------------
# Hardened JSON parser
# ---------------------------------------------------------------------------


def _check_json_depth_iterative(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise PaymosWebhookPayloadError(
                    f"JSON nesting depth exceeds maximum allowed limit ({max_depth}).",
                    code="json_depth_exceeded",
                )
        elif ch in ("}", "]"):
            depth -= 1


def _contains_surrogate(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def parse_safe_json(
    raw_bytes: bytes,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    """Strictly parse UTF-8 JSON (anti-depth, anti-dup-key, anti-proto-pollution, anti-NaN)."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise PaymosWebhookPayloadError("JSON payload must be bytes.", code="invalid_payload")
    try:
        text = bytes(raw_bytes).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PaymosWebhookPayloadError("Payload contains invalid UTF-8 bytes.", code="invalid_utf8") from exc

    if text.startswith("\ufeff"):
        raise PaymosWebhookPayloadError("Payload must not start with a UTF-8 BOM.", code="invalid_json")

    _check_json_depth_iterative(text, max_depth=max_depth)
    node_counter = [0]

    def _safe_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, val in pairs:
            node_counter[0] += 1
            if node_counter[0] > max_nodes:
                raise PaymosWebhookPayloadError(
                    f"JSON structure exceeds maximum allowed nodes ({max_nodes}).",
                    code="json_too_complex",
                )
            if _contains_surrogate(key):
                raise PaymosWebhookPayloadError(
                    "JSON key contains an unpaired UTF-16 surrogate.",
                    code="invalid_utf8",
                )
            if key in _PROTOTYPE_POLLUTION_KEYS:
                raise PaymosWebhookPayloadError(
                    f"Forbidden JSON key rejected: {key!r}.",
                    code="prototype_pollution_key",
                )
            if key in obj:
                raise PaymosWebhookPayloadError(
                    f"Duplicate JSON object key rejected: {key!r}.",
                    code="duplicate_json_key",
                )
            obj[key] = val
        return obj

    def _reject_const(token: str) -> NoReturn:
        raise PaymosWebhookPayloadError(
            f"Non-standard JSON numeric constant rejected: {token}.",
            code="invalid_json",
        )

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_safe_object_pairs,
            parse_constant=_reject_const,
        )
    except PaymosWebhookPayloadError:
        raise
    except (ValueError, RecursionError) as exc:
        raise PaymosWebhookPayloadError("Payload is not valid JSON.", code="invalid_json") from exc

    stack: list[Any] = [parsed]
    visited = 0
    while stack:
        current = stack.pop()
        visited += 1
        if visited > max_nodes:
            raise PaymosWebhookPayloadError(
                f"JSON structure exceeds maximum allowed nodes ({max_nodes}).",
                code="json_too_complex",
            )
        if isinstance(current, str):
            if _contains_surrogate(current):
                raise PaymosWebhookPayloadError(
                    "JSON string value contains an unpaired UTF-16 surrogate.",
                    code="invalid_utf8",
                )
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return parsed


# ---------------------------------------------------------------------------
# Canonical HMAC-SHA256 request signing (plugins/sdk-conformance/contract.json)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SignedRequest:
    """Canonical HMAC-SHA256 signed request artifacts with redacted repr/str."""

    timestamp: str
    body_hash: str
    string_to_sign: str
    signature: str
    authorization: str
    headers: Mapping[str, str]

    def __post_init__(self) -> None:
        if not isinstance(self.headers, MappingProxyType):
            object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    def __repr__(self) -> str:
        return (
            f"SignedRequest(timestamp={self.timestamp!r}, body_hash={self.body_hash!r}, "
            "signature='[REDACTED]', authorization='HMAC-SHA256 [REDACTED]')"
        )

    def __str__(self) -> str:
        return repr(self)


def _encode_utf8_or_none(value: str) -> Optional[bytes]:
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        return None


def _unquote_strict_or_none(value: str) -> Optional[str]:
    try:
        return unquote(value, errors="strict")
    except UnicodeDecodeError:
        return None


def _to_optional_bytes(body: Optional[RawBodyInput]) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        raw = _encode_utf8_or_none(body)
        if raw is None:
            raise ValueError("Request body string must be valid UTF-8.")
        return raw
    raise TypeError("Request body must be bytes, bytearray, memoryview, str, or None.")


def rfc3986_encode(value: str) -> str:
    """RFC 3986 percent-encoding keeping only unreserved characters '-._~'."""
    if not isinstance(value, str):
        raise TypeError("URI component must be a string.")
    if _encode_utf8_or_none(value) is None:
        raise ValueError("URI component must be valid UTF-8.")
    return quote(value, safe="-._~")


def encode_path_segment(value: str, field_name: str = "id") -> str:
    """Validate and RFC 3986 encode a single Paymos resource path segment."""
    if (
        not isinstance(value, str)
        or not value
        or not value.isascii()
        or _CONTROL_OR_C1_RE.search(value)
        or value in (".", "..")
        or ".." in value
        or any(ch.isspace() or ch in _FORBIDDEN_PATH_SEGMENT_CHARS for ch in value)
    ):
        raise ValueError(
            f"Parameter '{field_name}' must be a non-empty ASCII path segment without "
            "whitespace, traversal, delimiters, or control characters."
        )
    return rfc3986_encode(value)


def validate_request_path(path: str) -> str:
    """Validate an API path against traversal, CRLF, non-ASCII, and query/fragment smuggling."""
    if (
        not isinstance(path, str)
        or not _PRINTABLE_ASCII_PATH_RE.fullmatch(path)
        or path.startswith("//")
        or any(ch in path for ch in ("?", "#", "\\"))
        or _BAD_PERCENT_ESCAPE_RE.search(path)
        or _ENCODED_TRAVERSAL_RE.search(path)
    ):
        raise ValueError("Request path must start with '/' and contain only safe printable ASCII characters.")
    for segment in path.split("/"):
        if segment in (".", ".."):
            raise ValueError("Request path must not contain dot traversal segments.")
        decoded = _unquote_strict_or_none(segment)
        if decoded is None:
            raise ValueError("Request path contains invalid UTF-8 percent-encoding.")
        if (
            decoded in (".", "..")
            or "/" in decoded
            or "\\" in decoded
            or "\x00" in decoded
            or _CONTROL_OR_C1_RE.search(decoded)
        ):
            raise ValueError("Request path contains disallowed percent-encoded traversal or control characters.")
    return path


def build_canonical_query(params: Optional[Union[Mapping[str, Any], str]]) -> str:
    """Build canonical Paymos query string (RFC 3986 encoded, sorted keys & repeated values)."""
    if params is None or params in ("", "?"):
        return ""
    if isinstance(params, str):
        if not params.isascii() or _INVALID_QUERY_RE.search(params):
            raise ValueError("Query string must be ASCII without '#', whitespace, or control characters.")
        raw_query = params[1:] if params.startswith("?") else params
        if not raw_query:
            return ""
        if "?" in raw_query:
            raise ValueError("Query string must not contain multiple '?' characters.")
        pairs: list[tuple[str, str]] = []
        for pair in raw_query.split("&"):
            if not pair or "=" not in pair:
                raise ValueError("Each query parameter must be formatted as key=value.")
            rk, rv = pair.split("=", 1)
            if not rk or not rv or _BAD_PERCENT_ESCAPE_RE.search(rk) or _BAD_PERCENT_ESCAPE_RE.search(rv):
                raise ValueError("Query string contains malformed parameter or percent-encoding.")
            dk = _unquote_strict_or_none(rk)
            dv = _unquote_strict_or_none(rv)
            if not dk or not dv or _CONTROL_OR_C1_RE.search(dk) or _CONTROL_OR_C1_RE.search(dv):
                raise ValueError("Query parameters contain invalid UTF-8 or control characters.")
            pairs.append((rfc3986_encode(dk), rfc3986_encode(dv)))
        pairs.sort()
        return "?" + "&".join(f"{k}={v}" for k, v in pairs)

    if not isinstance(params, Mapping):
        raise TypeError("Query parameters must be a mapping, string, or None.")

    pairs = []
    for key, raw_value in params.items():
        if not isinstance(key, str) or not key or _CONTROL_OR_C1_RE.search(key):
            raise ValueError("Query parameter keys must be non-empty strings without controls.")
        if raw_value is None:
            continue
        enc_key = rfc3986_encode(key)
        if isinstance(raw_value, Sequence) and not isinstance(raw_value, (str, bytes, bytearray)):
            if not raw_value:
                raise ValueError(f"Query filter '{key}' cannot be empty.")
            for item in raw_value:
                if isinstance(item, bool) or not isinstance(item, (str, int)):
                    raise ValueError(f"Invalid query filter value for '{key}'.")
                s = str(item)
                if not s or _CONTROL_OR_C1_RE.search(s):
                    raise ValueError(f"Invalid query filter value for '{key}'.")
                pairs.append((enc_key, rfc3986_encode(s)))
        else:
            if isinstance(raw_value, bool) or not isinstance(raw_value, (str, int)):
                raise ValueError(f"Invalid query filter value for '{key}'.")
            s = str(raw_value)
            if not s or _CONTROL_OR_C1_RE.search(s):
                raise ValueError(f"Invalid query filter value for '{key}'.")
            pairs.append((enc_key, rfc3986_encode(s)))

    if not pairs:
        return ""
    pairs.sort()
    return "?" + "&".join(f"{k}={v}" for k, v in pairs)


def normalize_raw_query(query: Optional[Union[Mapping[str, Any], str]]) -> str:
    """Normalize a query string or mapping for request signing and transport."""
    if query is None or query in ("", "?"):
        return ""
    if isinstance(query, Mapping):
        return build_canonical_query(query)
    if isinstance(query, str):
        if not query.isascii() or _INVALID_QUERY_RE.search(query):
            raise ValueError("Request query must be ASCII without '#', whitespace, or control characters.")
        raw_q = query[1:] if query.startswith("?") else query
        if "?" in raw_q or _BAD_PERCENT_ESCAPE_RE.search(raw_q) or _ENCODED_CONTROL_RE.search(raw_q):
            raise ValueError("Request query contains malformed or disallowed percent-encoding.")
        decoded_q = _unquote_strict_or_none(raw_q)
        if decoded_q is None or _CONTROL_OR_C1_RE.search(decoded_q):
            raise ValueError("Request query contains invalid UTF-8 or control characters.")
        return f"?{raw_q}" if raw_q else ""
    raise TypeError("Request query must be a string, mapping, or None.")


def sha256_body_hash(body: Optional[RawBodyInput] = None) -> str:
    """Return lowercase hex SHA-256 of body bytes, or '' when empty (NEVER sha256(''))."""
    raw = _to_optional_bytes(body)
    if not raw:
        return ""
    return hashlib.sha256(raw).hexdigest()


def normalize_signing_timestamp(timestamp: Union[int, str]) -> str:
    """Validate and normalize a non-negative Unix timestamp string for signing."""
    if isinstance(timestamp, bool):
        raise ValueError("Request timestamp must be a non-negative integer Unix timestamp.")
    if isinstance(timestamp, int):
        if timestamp < 0 or timestamp > MAX_PAYMOS_UNIX_TIMESTAMP:
            raise ValueError(f"Request timestamp must be between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}.")
        return str(timestamp)
    if isinstance(timestamp, str):
        if not _CANONICAL_NONNEG_INT_RE.fullmatch(timestamp):
            raise ValueError("Request timestamp must be a canonical non-negative integer string.")
        parsed = int(timestamp)
        if parsed < 0 or parsed > MAX_PAYMOS_UNIX_TIMESTAMP:
            raise ValueError(f"Request timestamp must be between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}.")
        return timestamp
    raise TypeError("Request timestamp must be an int or str.")


def build_string_to_sign(
    timestamp: Union[int, str],
    method: str,
    path: str,
    query: Optional[Union[Mapping[str, Any], str]] = "",
    body: Optional[RawBodyInput] = None,
) -> str:
    """Build canonical string-to-sign: '{timestamp}\\n{METHOD}\\n{path}\\n{query}\\n{body_hash}'."""
    ts_str = normalize_signing_timestamp(timestamp)
    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    clean_path = validate_request_path(path)
    query_str = normalize_raw_query(query)
    body_hash = sha256_body_hash(body)
    return f"{ts_str}\n{method.upper()}\n{clean_path}\n{query_str}\n{body_hash}"


def sign_request_headers(
    api_key: str,
    api_secret: str,
    timestamp: Union[int, str],
    method: str,
    path: str,
    query: Optional[Union[Mapping[str, Any], str]] = "",
    body: Optional[RawBodyInput] = None,
) -> SignedRequest:
    """Sign a Paymos Merchant API v1 request using canonical HMAC-SHA256."""
    if not isinstance(api_key, str) or not _VALID_API_KEY_RE.fullmatch(api_key):
        raise ValueError("api_key must be non-empty printable ASCII without whitespace, ':', or controls.")
    if _WIDGET_KEY_PREFIX_RE.match(api_key):
        raise ValueError(
            "Widget keys ('wgt_*') cannot sign Paymos Merchant API requests; "
            "use a Payment key ('pk_live_*'/'pk_test_*') or Payout key ('rk_live_*'/'rk_test_*')."
        )
    if _FORBIDDEN_API_KEY_PREFIX_RE.match(api_key):
        raise ValueError("api_key must be a Paymos API key (pk_live_*, pk_test_*, rk_live_*, or rk_test_*).")
    if not isinstance(api_secret, str) or not api_secret or not _PRINTABLE_ASCII_SECRET_RE.fullmatch(api_secret):
        raise ValueError("api_secret must be non-empty printable ASCII without whitespace or controls.")
    if _FORBIDDEN_SECRET_PREFIX_RE.match(api_secret):
        raise ValueError("api_secret must be a Paymos API secret (sk_live_* or sk_test_*).")
    if _SK_PREFIX_RE.match(api_secret) and not _API_SECRET_RE.fullmatch(api_secret):
        raise ValueError("api_secret starting with 'sk_' must use 'sk_test_*' or 'sk_live_*' with suffix.")

    key_env = _API_KEY_RE.fullmatch(api_key)
    secret_env = _API_SECRET_RE.fullmatch(api_secret)
    if key_env is not None and secret_env is not None and key_env.group(2) != secret_env.group(1):
        raise ValueError(
            f"api_secret environment ({secret_env.group(1)}) does not match api_key environment ({key_env.group(2)})."
        )

    ts_str = normalize_signing_timestamp(timestamp)
    canonical = build_string_to_sign(ts_str, method, path, query, body)
    body_hash = sha256_body_hash(body)
    digest = hmac.new(api_secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).digest()
    signature = base64.b64encode(digest).decode("ascii")
    authorization = f"{AUTHORIZATION_SCHEME} {api_key}:{signature}"
    headers = MappingProxyType(
        {
            "Authorization": authorization,
            REQUEST_TIMESTAMP_HEADER: ts_str,
        }
    )
    return SignedRequest(
        timestamp=ts_str,
        body_hash=body_hash,
        string_to_sign=canonical,
        signature=signature,
        authorization=authorization,
        headers=headers,
    )


def validate_api_key(api_key: Any) -> tuple[str, str, str]:
    """Validate Paymos API key and return (key, key_type, environment)."""
    if not isinstance(api_key, str) or not api_key:
        raise PaymosConfigurationError(
            "PAYMOS_API_KEY must be a Paymos API key (pk_live_*, pk_test_*, rk_live_*, or rk_test_*)."
        )
    if _WIDGET_KEY_PREFIX_RE.match(api_key):
        raise PaymosSecurityError(
            "Widget keys ('wgt_*') cannot authenticate Paymos Merchant API requests.",
            code="widget_key_refused",
        )
    match = _API_KEY_RE.fullmatch(api_key)
    if match is None:
        raise PaymosConfigurationError(
            "API key must start with pk_live_, pk_test_, rk_live_, or rk_test_ with printable ASCII suffix."
        )
    prefix, env = match.group(1), match.group(2)
    return api_key, ("payment" if prefix == "pk" else "payout"), env


def validate_api_secret(api_secret: Any, expected_env: str) -> str:
    """Validate Paymos API signing secret (sk_test_* or sk_live_*) matching key environment."""
    if not isinstance(api_secret, str) or not api_secret or api_secret != api_secret.strip():
        raise PaymosConfigurationError("API secret must be a non-empty sk_test_* or sk_live_* secret.")
    if _FORBIDDEN_SECRET_PREFIX_RE.match(api_secret):
        raise PaymosConfigurationError("API secret must be a Paymos API secret (sk_test_* or sk_live_*).")
    match = _API_SECRET_RE.fullmatch(api_secret)
    if match is None:
        raise PaymosConfigurationError("API secret must start with sk_test_ or sk_live_ with printable ASCII suffix.")
    if match.group(1) != expected_env:
        raise PaymosConfigurationError(
            f"API secret environment ({match.group(1)}) does not match API key environment ({expected_env})."
        )
    return api_secret


def validate_sandbox_credentials(api_key: Any, api_secret: Any) -> tuple[str, str]:
    """Fail-closed Sandbox guard: strictly requires pk_test_* + sk_test_*; refuses live & payout keys."""
    if not isinstance(api_key, str) or not api_key or api_key.strip() != api_key:
        raise PaymosConfigurationError("Paymos Sandbox API key is missing or contains whitespace.")
    if not isinstance(api_secret, str) or not api_secret or api_secret.strip() != api_secret:
        raise PaymosConfigurationError("Paymos Sandbox API secret is missing or contains whitespace.")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in api_key) or ":" in api_key:
        raise PaymosConfigurationError("Paymos Sandbox API key contains disallowed characters.")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in api_secret):
        raise PaymosConfigurationError("Paymos Sandbox API secret contains disallowed characters.")

    key_lower = api_key.lower()
    secret_lower = api_secret.lower()

    if key_lower.startswith("pk_live_"):
        raise PaymosSecurityError(
            "Production live API keys (pk_live_*) are strictly refused by sandbox-smoke. "
            "Provide a Sandbox Payment key starting with 'pk_test_'.",
            code="live_key_refused",
        )
    if key_lower.startswith(("rk_live_", "rk_test_")):
        raise PaymosSecurityError(
            "Payout keys (rk_*) are refused by sandbox-smoke. "
            "Provide a Sandbox Payment key starting with 'pk_test_'.",
            code="payout_key_refused",
        )
    if key_lower.startswith("wgt_"):
        raise PaymosSecurityError(
            "Widget keys (wgt_*) are refused by sandbox-smoke. "
            "Provide a Sandbox Payment key starting with 'pk_test_'.",
            code="widget_key_refused",
        )
    if not api_key.startswith("pk_test_") or len(api_key) <= len("pk_test_"):
        raise PaymosSecurityError(
            "sandbox-smoke requires a Sandbox Payment key starting with 'pk_test_'.",
            code="invalid_sandbox_key",
        )

    if secret_lower.startswith("sk_live_"):
        raise PaymosSecurityError(
            "Production live API secrets (sk_live_*) are strictly refused by sandbox-smoke. "
            "Provide a Sandbox API secret starting with 'sk_test_'.",
            code="live_secret_refused",
        )
    if not api_secret.startswith("sk_test_") or len(api_secret) <= len("sk_test_"):
        raise PaymosSecurityError(
            "sandbox-smoke requires a Sandbox API secret starting with 'sk_test_'.",
            code="invalid_sandbox_secret",
        )
    return api_key, api_secret


# ---------------------------------------------------------------------------
# Offline X-Webhook-Signature signing & constant-time verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParsedWebhookHeader:
    timestamp: int
    timestamp_str: str
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    valid: bool
    reason: Optional[str] = None
    message: str = ""
    timestamp: Optional[int] = None
    matched_index: Optional[int] = None
    matched_secret_index: Optional[int] = None
    signature_count: int = 0
    skew_seconds: Optional[int] = None


def validate_webhook_secret(secret: str) -> str:
    """Validate a webhook signing secret fail-closed."""
    if not isinstance(secret, str) or not secret:
        raise PaymosConfigurationError("Webhook signing secret must not be empty.")
    if secret.strip() != secret:
        raise PaymosConfigurationError("Webhook signing secret must not contain surrounding whitespace.")
    for ch in secret:
        code = ord(ch)
        if code <= 0x1F or code == 0x7F or (0x80 <= code <= 0x9F) or (0xD800 <= code <= 0xDFFF):
            raise PaymosConfigurationError("Webhook signing secret contains disallowed control characters.")
    lower = secret.lower()
    if lower in ("whsec_", "whsec_live_", "whsec_test_"):
        raise PaymosConfigurationError("Webhook signing secret must include secret material after prefix.")
    for api_prefix in ("pk_live_", "pk_test_", "rk_live_", "rk_test_", "sk_live_", "sk_test_", "wgt_"):
        if lower.startswith(api_prefix):
            raise PaymosConfigurationError("Webhook signing secret must not be a Paymos API key or API secret.")
    return secret


def collect_webhook_secrets(primary_raw: str, previous_raw: Optional[str] = None) -> tuple[str, ...]:
    """Collect active and optional previous rotating webhook secrets (supports comma-separated lists)."""
    candidates: list[str] = []
    if not isinstance(primary_raw, str) or not primary_raw:
        raise PaymosConfigurationError("Primary webhook signing secret is empty.")
    for item in primary_raw.split(","):
        candidates.append(validate_webhook_secret(item))
    if previous_raw is not None and previous_raw != "":
        if not isinstance(previous_raw, str):
            raise PaymosConfigurationError("Previous webhook signing secret must be a string.")
        for item in previous_raw.split(","):
            candidates.append(validate_webhook_secret(item))
    if len(candidates) > MAX_WEBHOOK_SECRETS:
        raise PaymosConfigurationError(f"At most {MAX_WEBHOOK_SECRETS} webhook secrets are allowed.")
    deduped: list[str] = []
    seen: set[str] = set()
    for secret in candidates:
        if secret not in seen:
            seen.add(secret)
            deduped.append(secret)
    return tuple(deduped)


def _to_required_bytes(body: Any) -> Optional[bytes]:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        return _encode_utf8_or_none(body)
    return None


def _normalize_webhook_secrets(secret: Optional[SecretInput]) -> Optional[list[bytes]]:
    if secret is None:
        return None
    if isinstance(secret, str):
        items: list[Any] = [secret]
    elif isinstance(secret, Sequence) and not isinstance(secret, (bytes, bytearray, memoryview)):
        items = list(secret)
    else:
        return None
    if not items or len(items) > MAX_WEBHOOK_SECRETS:
        return None
    encoded: list[bytes] = []
    for item in items:
        if not isinstance(item, str) or not item or not item.strip():
            return None
        raw = _encode_utf8_or_none(item)
        if raw is None:
            return None
        encoded.append(raw)
    return encoded


def parse_webhook_signature_header(header: Optional[str]) -> Optional[ParsedWebhookHeader]:
    """Strictly parse X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]."""
    if (
        not isinstance(header, str)
        or not header
        or len(header) > MAX_WEBHOOK_HEADER_LENGTH
        or _NON_VISIBLE_ASCII_RE.search(header)
    ):
        return None

    parts = header.split(",")
    if len(parts) > MAX_WEBHOOK_SEGMENTS:
        return None

    timestamp: Optional[int] = None
    timestamp_str = ""
    signatures: list[str] = []

    for part in parts:
        if not part:
            return None
        sep_idx = part.find("=")
        if sep_idx < 1:
            return None
        key = part[:sep_idx]
        value = part[sep_idx + 1 :]
        if not value:
            return None
        if key == "t":
            if timestamp is not None or not _CANONICAL_POS_INT_RE.fullmatch(value):
                return None
            parsed_ts = int(value)
            if parsed_ts > MAX_PAYMOS_UNIX_TIMESTAMP:
                return None
            timestamp = parsed_ts
            timestamp_str = value
        elif key == "v1":
            if not _LOWER_HEX_64_RE.fullmatch(value) or len(signatures) >= MAX_WEBHOOK_SIGNATURES:
                return None
            signatures.append(value)
        elif _FUTURE_VERSION_KEY_RE.fullmatch(key) and _LOWER_EVEN_HEX_RE.fullmatch(value):
            continue
        else:
            return None

    if timestamp is None or not signatures:
        return None
    return ParsedWebhookHeader(timestamp=timestamp, timestamp_str=timestamp_str, signatures=tuple(signatures))


def sign_webhook_payload(secret: str, timestamp: int, raw_body: RawBodyInput) -> str:
    """Compute lowercase hex HMAC-SHA256 webhook signature over '{timestamp}.{raw_body}'."""
    validate_webhook_secret(secret)
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp <= 0 or timestamp > MAX_PAYMOS_UNIX_TIMESTAMP:
        raise ValueError(f"Webhook timestamp must be an integer between 1 and {MAX_PAYMOS_UNIX_TIMESTAMP}.")
    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise ValueError("Webhook raw_body must be bytes or valid UTF-8 string.")
    payload = f"{timestamp}.".encode("ascii") + raw_bytes
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def verify_webhook_signature_detailed(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[SecretInput],
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
    ignore_timestamp: bool = False,
) -> WebhookVerificationResult:
    """Offline fail-closed X-Webhook-Signature verification with constant-time compare."""
    secret_bytes_list = _normalize_webhook_secrets(secret)
    if secret_bytes_list is None:
        return WebhookVerificationResult(
            valid=False,
            reason="empty_secret",
            message="At least one valid non-empty UTF-8 webhook signing secret is required.",
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body",
            message="Webhook raw_body must be bytes or valid UTF-8 string.",
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or not (MIN_WEBHOOK_TOLERANCE_SECONDS <= tolerance_seconds <= MAX_WEBHOOK_TOLERANCE_SECONDS)
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_tolerance",
            message=(
                f"Webhook replay tolerance must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
            ),
        )

    if now_seconds is None:
        current = int(time.time())
    else:
        if isinstance(now_seconds, bool) or not isinstance(now_seconds, int) or now_seconds < 0:
            return WebhookVerificationResult(
                valid=False,
                reason="invalid_timestamp",
                message="Reference Unix timestamp must be a non-negative integer.",
            )
        current = now_seconds

    if not isinstance(signature_header, str) or not signature_header:
        return WebhookVerificationResult(
            valid=False,
            reason="missing_signature",
            message=f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return WebhookVerificationResult(
            valid=False,
            reason="malformed_header",
            message=f"Malformed {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    skew = abs(current - parsed.timestamp)
    if not ignore_timestamp and skew > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_skew",
            message=f"Webhook timestamp skew ({skew}s) exceeds the {tolerance_seconds}s replay window.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    signed_payload = f"{parsed.timestamp_str}.".encode("ascii") + raw_bytes
    expected_digests = [hmac.new(k, signed_payload, hashlib.sha256).digest() for k in secret_bytes_list]
    candidate_digests = [bytes.fromhex(sig_hex) for sig_hex in parsed.signatures]

    # Constant-time comparison across every (secret, v1) pair with zero early exits.
    matched_index: Optional[int] = None
    matched_secret_index: Optional[int] = None
    for secret_idx, expected_digest in enumerate(expected_digests):
        for sig_idx, candidate_digest in enumerate(candidate_digests):
            if hmac.compare_digest(candidate_digest, expected_digest) and matched_index is None:
                matched_index = sig_idx
                matched_secret_index = secret_idx

    if matched_index is not None:
        return WebhookVerificationResult(
            valid=True,
            timestamp=parsed.timestamp,
            matched_index=matched_index,
            matched_secret_index=matched_secret_index,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    return WebhookVerificationResult(
        valid=False,
        reason="signature_mismatch",
        message="Webhook HMAC-SHA256 signature did not match payload bytes.",
        timestamp=parsed.timestamp,
        signature_count=len(parsed.signatures),
        skew_seconds=skew,
    )


def verify_webhook_signature(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[SecretInput],
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
    ignore_timestamp: bool = False,
) -> bool:
    """Return True iff X-Webhook-Signature is valid for raw_body."""
    return verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        ignore_timestamp=ignore_timestamp,
    ).valid


def parse_webhook_event(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[SecretInput],
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
    ignore_timestamp: bool = False,
    expected_event_type: Optional[str] = None,
    require_canonical_event_type: bool = True,
) -> tuple[dict[str, Any], WebhookVerificationResult]:
    """Verify X-Webhook-Signature over exact raw bytes, then decode and validate envelope."""
    secret_list: list[str]
    if isinstance(secret, str):
        secret_list = [secret] if secret else []
    elif isinstance(secret, Sequence) and not isinstance(secret, (bytes, bytearray, memoryview)):
        secret_list = [s for s in secret if isinstance(s, str) and s]
    else:
        secret_list = []

    result = verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        ignore_timestamp=ignore_timestamp,
    )
    if not result.valid:
        raise PaymosWebhookSignatureError(
            result.reason or "signature_mismatch",
            result.message or "Webhook signature verification failed.",
            timestamp=result.timestamp,
            skew_seconds=result.skew_seconds,
            secret_values=secret_list,
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None or not raw_bytes:
        raise PaymosWebhookPayloadError("Webhook body must be non-empty UTF-8 bytes.", code="empty_payload")

    parsed = parse_safe_json(raw_bytes)
    if not isinstance(parsed, dict):
        raise PaymosWebhookPayloadError("Webhook JSON root must be an object.", code="invalid_envelope")

    event_id = parsed.get("event_id")
    if not isinstance(event_id, str) or not _SAFE_ID_RE.fullmatch(event_id):
        raise PaymosWebhookPayloadError(
            "Webhook envelope field 'event_id' must be a safe non-empty ASCII identifier.",
            code="invalid_envelope",
        )
    event_type = parsed.get("event_type")
    if not isinstance(event_type, str) or not _SAFE_ID_RE.fullmatch(event_type):
        raise PaymosWebhookPayloadError(
            "Webhook envelope field 'event_type' must be a safe non-empty ASCII identifier.",
            code="invalid_envelope",
        )
    if require_canonical_event_type and not is_webhook_event_type(event_type):
        raise PaymosWebhookPayloadError(
            f"Unsupported Paymos webhook event_type: {event_type!r}.",
            code="unknown_event_type",
        )
    if expected_event_type and event_type != expected_event_type:
        raise PaymosWebhookPayloadError(
            f"Webhook event_type {event_type!r} did not match expected_event_type {expected_event_type!r}.",
            code="event_type_mismatch",
        )
    version = parsed.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise PaymosWebhookPayloadError("Webhook 'version' must be a positive integer.", code="invalid_envelope")
    occurred_at = parsed.get("occurred_at")
    if isinstance(occurred_at, bool) or not isinstance(occurred_at, int) or not (0 <= occurred_at <= MAX_PAYMOS_UNIX_TIMESTAMP):
        raise PaymosWebhookPayloadError("Webhook 'occurred_at' must be a valid Unix timestamp.", code="invalid_envelope")
    data = parsed.get("data")
    if not isinstance(data, dict):
        raise PaymosWebhookPayloadError("Webhook 'data' must be a JSON object.", code="invalid_envelope")

    if event_type in INVOICE_WEBHOOK_EVENTS:
        inv_id = data.get("invoice_id")
        if not isinstance(inv_id, str) or not inv_id.strip():
            raise PaymosWebhookPayloadError("Invoice webhook data requires 'invoice_id'.", code="invalid_envelope")
    elif event_type in WITHDRAWAL_WEBHOOK_EVENTS:
        wdr_id = data.get("withdrawal_id")
        if not isinstance(wdr_id, str) or not wdr_id.strip():
            raise PaymosWebhookPayloadError("Withdrawal webhook data requires 'withdrawal_id'.", code="invalid_envelope")
    elif event_type in PAYMENT_CHANNEL_WEBHOOK_EVENTS:
        dep_id = data.get("id")
        if not isinstance(dep_id, str) or not dep_id.strip():
            raise PaymosWebhookPayloadError("Payment channel deposit webhook data requires 'id'.", code="invalid_envelope")

    return parsed, result


def read_bounded_regular_file(path: str, max_bytes: int) -> bytes:
    """Read raw webhook payload bytes from a regular file refusing symlinks, FIFOs, and oversize files."""
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        raise PaymosConfigurationError("payload_file must be a non-empty path without NUL bytes.")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not (MIN_BODY_BYTES <= max_bytes <= MAX_BODY_BYTES):
        raise PaymosConfigurationError(f"max_body_bytes must be between {MIN_BODY_BYTES} and {MAX_BODY_BYTES}.")

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if o_nofollow == 0:
        try:
            lst = os.lstat(path)
        except OSError as exc:
            raise PaymosWebhookPayloadError(f"Unable to access webhook payload file: {path}", code="payload_unreadable") from exc
        if stat.S_ISLNK(lst.st_mode):
            raise PaymosWebhookPayloadError("payload_file must not be a symbolic link.", code="invalid_payload_file")

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | o_nofollow
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PaymosWebhookPayloadError("payload_file must not be a symbolic link.", code="invalid_payload_file") from exc
        if exc.errno == errno.EISDIR or os.path.isdir(path):
            raise PaymosWebhookPayloadError(
                "payload_file must reference a regular file.", code="invalid_payload_file"
            ) from exc
        raise PaymosWebhookPayloadError(f"Unable to open webhook payload file: {path}", code="payload_unreadable") from exc

    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PaymosWebhookPayloadError("payload_file must reference a regular file.", code="invalid_payload_file")
        if st.st_size > max_bytes:
            raise PaymosWebhookPayloadError(
                f"Webhook payload file ({st.st_size} bytes) exceeds max_body_bytes ({max_bytes}).",
                code="payload_too_large",
            )
        fd_owned = False
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except PaymosWebhookPayloadError:
        raise
    except OSError as exc:
        raise PaymosWebhookPayloadError(f"Failed to read webhook payload file: {path}", code="payload_unreadable") from exc
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(data) > max_bytes:
        raise PaymosWebhookPayloadError(
            f"Webhook payload exceeds max_body_bytes ({max_bytes}).", code="payload_too_large"
        )
    if not data:
        raise PaymosWebhookPayloadError("Webhook payload file is empty.", code="empty_payload")
    return data


# ---------------------------------------------------------------------------
# Checkout URL & API origin validation + hardened no-redirect HTTPS transport
# ---------------------------------------------------------------------------


def validate_checkout_url(url: str) -> str:
    """Validate hosted checkout URL strictly on https://paymos.io or https://*.paymos.io."""
    if not isinstance(url, str) or not url or len(url) > _MAX_URL_LENGTH:
        raise PaymosConfigurationError("Checkout URL must be a non-empty HTTPS URL up to 2048 chars.")
    if not url.isascii() or _DISALLOWED_URL_CHARS_RE.search(url) or not url.startswith("https://"):
        raise PaymosConfigurationError("Checkout URL must use https:// on paymos.io or *.paymos.io.")
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise PaymosConfigurationError("Checkout URL could not be parsed.") from exc
    if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise PaymosConfigurationError("Checkout URL must use https:// without embedded credentials.")
    if ":" in parsed.netloc or "[" in parsed.netloc or "]" in parsed.netloc:
        raise PaymosConfigurationError("Checkout URL must not specify custom ports or IP literals.")
    host = (parsed.hostname or "").lower()
    if not host or host != parsed.netloc.lower() or len(host) > 253 or host.startswith(".") or host.endswith(".") or ".." in host:
        raise PaymosConfigurationError("Checkout URL contains a malformed hostname.")
    labels = host.split(".")
    if len(labels) < 2 or any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        raise PaymosConfigurationError("Checkout URL hostname failed RFC 1123 validation.")
    if host != "paymos.io" and not host.endswith(".paymos.io"):
        raise PaymosConfigurationError("Checkout URL host must be paymos.io or a *.paymos.io subdomain.")
    cur = url
    for _ in range(5):
        if _ENCODED_CONTROL_RE.search(cur) or _DISALLOWED_URL_CHARS_RE.search(cur):
            raise PaymosConfigurationError("Checkout URL must not contain percent-encoded control characters.")
        if any(snippet in cur.lower() for snippet in _SECRET_SNIPPETS):
            raise PaymosConfigurationError("Checkout URL must never contain secret credentials.")
        try:
            decoded = unquote(cur, errors="strict")
        except UnicodeDecodeError as exc:
            raise PaymosConfigurationError("Checkout URL contains invalid UTF-8 escapes.") from exc
        if decoded == cur:
            break
        cur = decoded
    if not parsed.path or parsed.path == "/":
        raise PaymosConfigurationError("Checkout URL must include an invoice path.")
    return url


def is_valid_base_url(raw_url: str) -> bool:
    """Return True iff raw_url is strictly https://api.paymos.io."""
    if not isinstance(raw_url, str) or not raw_url or _NON_VISIBLE_ASCII_RE.search(raw_url):
        return False
    if _CANONICAL_API_BASE_URL_RE.fullmatch(raw_url) is None:
        return False
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme.lower() == "https"
        and (parsed.hostname or "").lower() == "api.paymos.io"
        and port in (None, 443)
        and parsed.username is None
        and parsed.password is None
        and parsed.path in ("", "/")
        and parsed.query == ""
        and parsed.fragment == ""
    )


def normalize_base_url(raw_url: str, *, _allow_insecure_loopback: bool = False) -> str:
    """Strictly pin API origin to https://api.paymos.io (loopback allowed only for internal tests)."""
    if _allow_insecure_loopback and isinstance(raw_url, str) and not _NON_VISIBLE_ASCII_RE.search(raw_url):
        if _RAW_LOOPBACK_ORIGIN_RE.fullmatch(raw_url) is not None:
            parsed = urlsplit(raw_url)
            port = parsed.port
            if port is not None and not (1 <= port <= 65535):
                raise PaymosConfigurationError("Loopback test port must be 1..65535.")
            host = (parsed.hostname or "").lower()
            host_repr = f"[{host}]" if ":" in host else host
            scheme = parsed.scheme.lower()
            default_port = 443 if scheme == "https" else 80
            if port is not None and port != default_port:
                return f"{scheme}://{host_repr}:{port}"
            return f"{scheme}://{host_repr}"
    if not is_valid_base_url(raw_url):
        raise PaymosSecurityError(
            "API base URL must be https://api.paymos.io; arbitrary origins and cleartext http:// are refused.",
            code="invalid_api_origin",
        )
    return API_BASE_URL


def _validate_resolved_ip(raw_ip: str, *, allow_loopback: bool = False) -> None:
    if "%" in raw_ip:
        raise PaymosSecurityError("Scoped/zone-ID IP addresses are blocked.", code="ssrf_blocked")
    try:
        ip_obj: Any = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise PaymosSecurityError("Target resolved to an invalid IP address.", code="ssrf_blocked") from exc
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.sixtofour is not None or ip_obj.teredo is not None:
            raise PaymosSecurityError("Tunneled IPv6 addresses are blocked.", code="ssrf_blocked")
        if ip_obj in _NAT64_NET or ip_obj in _NAT64_LOCAL_NET:
            raise PaymosSecurityError("NAT64 IPv6 addresses are blocked.", code="ssrf_blocked")
        if ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
    if ip_obj.is_loopback:
        if allow_loopback:
            return
        raise PaymosSecurityError("Loopback addresses are blocked.", code="ssrf_blocked")
    if (
        ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or (isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.is_site_local)
        or (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET)
        or not ip_obj.is_global
    ):
        raise PaymosSecurityError("Target resolves to a non-global IP address.", code="ssrf_blocked")


class NoRedirectHandler(HTTPRedirectHandler):
    """Refuses every HTTP 3xx redirect fail-closed so Authorization headers never leak."""

    def http_error_302(  # type: ignore[override]
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(  # type: ignore[override]
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[Request]:
        return None


def _connect_validated_socket(
    host: str,
    port: int,
    timeout: Optional[float],
    source_address: Optional[tuple[str, int]],
    allow_loopback: bool,
) -> socket.socket:
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not infos:
        raise PaymosSecurityError("Target host could not be resolved.", code="ssrf_blocked")
    validated: list[tuple[int, int, int, tuple[Any, ...]]] = []
    for family, socktype, proto, _canon, sockaddr in infos:
        _validate_resolved_ip(str(sockaddr[0]), allow_loopback=allow_loopback)
        validated.append((family, socktype, proto, sockaddr))
    last_err: Optional[OSError] = None
    for family, socktype, proto, sockaddr in validated:
        sock: Optional[socket.socket] = None
        try:
            sock = socket.socket(family, socktype, proto)
            if timeout is not None:
                sock.settimeout(timeout)
            if source_address is not None:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    if last_err is not None:
        raise last_err
    raise PaymosSecurityError("Failed to establish a validated connection.", code="ssrf_blocked")


class _ValidatedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args: Any, allow_loopback: bool = False, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._allow_loopback = allow_loopback

    def connect(self) -> None:
        self.sock = _connect_validated_socket(
            self.host, self.port, self.timeout, self.source_address, self._allow_loopback
        )


class _ValidatedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args: Any, allow_loopback: bool = False, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._allow_loopback = allow_loopback

    def connect(self) -> None:
        raw_sock = _connect_validated_socket(
            self.host, self.port, self.timeout, self.source_address, self._allow_loopback
        )
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise


class _ValidatedHTTPHandler(HTTPHandler):
    def __init__(self, *, allow_loopback: bool = False) -> None:
        super().__init__()
        self._allow_loopback = allow_loopback

    def http_open(self, req: Request) -> Any:
        allow_loopback = self._allow_loopback

        def _factory(host: str, **kwargs: Any) -> _ValidatedHTTPConnection:
            return _ValidatedHTTPConnection(host, allow_loopback=allow_loopback, **kwargs)

        return self.do_open(_factory, req)


class _ValidatedHTTPSHandler(HTTPSHandler):
    def __init__(self, *, context: ssl.SSLContext, allow_loopback: bool = False) -> None:
        super().__init__(context=context)
        self._allow_loopback = allow_loopback

    def https_open(self, req: Request) -> Any:
        allow_loopback = self._allow_loopback

        def _factory(host: str, **kwargs: Any) -> _ValidatedHTTPSConnection:
            return _ValidatedHTTPSConnection(
                host, context=self._context, allow_loopback=allow_loopback, **kwargs
            )

        return self.do_open(_factory, req)


def build_ssl_context() -> ssl.SSLContext:
    """Create a hardened TLS 1.2+ SSLContext using system trust roots."""
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def parse_retry_after_seconds(
    headers: Optional[Mapping[str, str]],
    *,
    now: Optional[float] = None,
    max_delay_seconds: float = MAX_RETRY_DELAY_SECONDS,
) -> Optional[float]:
    """Parse HTTP Retry-After (delta-seconds or HTTP-date) into bounded seconds."""
    if not headers:
        return None
    raw_value: Optional[str] = None
    for key, val in headers.items():
        if _to_ascii_lower(str(key)) == "retry-after":
            raw_value = str(val).strip()
            break
    if not raw_value:
        return None
    cap = max(0.0, float(max_delay_seconds)) if math.isfinite(max_delay_seconds) else MAX_RETRY_DELAY_SECONDS
    if raw_value.isascii() and raw_value.isdigit():
        significant = raw_value.lstrip("0") or "0"
        if len(significant) > 10:
            return min(MAX_PARSED_RETRY_AFTER_SECONDS, cap)
        return min(max(0.0, float(int(significant))), cap)
    try:
        dt = parsedate_to_datetime(raw_value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now_ts = time.time() if now is None else float(now)
        if not math.isfinite(now_ts):
            return None
        return min(max(0.0, dt.timestamp() - now_ts), cap)
    except (TypeError, ValueError, OverflowError):
        return None


def _find_underlying_socket(fp: Any) -> Any:
    visited: set[int] = set()
    current = fp
    for _ in range(8):
        if current is None or id(current) in visited:
            return None
        visited.add(id(current))
        if callable(getattr(current, "settimeout", None)):
            return current
        next_obj = None
        for attr in ("_sock", "raw", "fp"):
            candidate = getattr(current, attr, None)
            if candidate is not None and id(candidate) not in visited:
                next_obj = candidate
                break
        current = next_obj
    return None


def _read_bounded_bytes(
    fp: Any,
    headers: Mapping[str, str],
    max_response_bytes: int,
    deadline: float,
    secret_values: Sequence[str] = (),
) -> bytes:
    for key, val in headers.items():
        if key.lower() == "content-length":
            raw_len = str(val).strip()
            if raw_len.isascii() and raw_len.isdigit() and int(raw_len) > max_response_bytes:
                raise PaymosResponseTooLargeError(
                    f"HTTP response exceeded max_response_bytes limit ({max_response_bytes} bytes).",
                    secret_values=secret_values,
                )
            break

    stream = fp.fp if isinstance(fp, HTTPError) and getattr(fp, "fp", None) is not None else fp
    sock = _find_underlying_socket(stream)
    read1_fn = getattr(stream, "read1", None)
    use_read1 = callable(read1_fn)
    chunks: list[bytes] = []
    total = 0

    while True:
        remaining_time = deadline - time.monotonic()
        if remaining_time <= 0:
            raise TimeoutError("HTTP response timed out while reading body.")
        if sock is not None:
            try:
                sock.settimeout(max(0.001, remaining_time))
            except OSError:
                pass
        read_size = min(_RESPONSE_CHUNK_SIZE, max_response_bytes - total + 1)
        chunk = read1_fn(read_size) if use_read1 else stream.read(min(read_size, 4096))
        if time.monotonic() > deadline:
            raise TimeoutError("HTTP response timed out while reading body.")
        if not chunk:
            break
        total += len(chunk)
        if total > max_response_bytes:
            raise PaymosResponseTooLargeError(
                f"HTTP response exceeded max_response_bytes limit ({max_response_bytes} bytes).",
                secret_values=secret_values,
            )
        chunks.append(chunk)
    return b"".join(chunks)


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes
    headers: Mapping[str, str]


TransportFn = Callable[[str, str, Mapping[str, str], Optional[bytes], float, bool], HttpResponse]


def default_http_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: Optional[bytes],
    timeout: float,
    allow_loopback: bool,
) -> HttpResponse:
    """Hardened stdlib HTTPS transport (explicit OpenerDirector, TLS 1.2+, NoRedirectHandler, 2 MiB cap)."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise PaymosSecurityError("Only HTTPS URLs are permitted.", code="invalid_api_origin") from None
    scheme = parsed.scheme.lower()
    allowed_schemes = ("https", "http") if allow_loopback else ("https",)
    if scheme not in allowed_schemes:
        raise PaymosSecurityError("Only HTTPS URLs are permitted.", code="invalid_api_origin")

    tls_context = build_ssl_context()
    opener = OpenerDirector()
    opener.add_handler(ProxyHandler({}))
    opener.add_handler(NoRedirectHandler())
    opener.add_handler(_ValidatedHTTPSHandler(context=tls_context, allow_loopback=allow_loopback))
    if allow_loopback:
        opener.add_handler(_ValidatedHTTPHandler(allow_loopback=True))
    opener.add_handler(HTTPDefaultErrorHandler())
    opener.add_handler(HTTPErrorProcessor())

    req = Request(url=url, data=body, headers=dict(headers), method=method)
    deadline = time.monotonic() + max(1.0, float(timeout) * 1.5)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status_code = int(getattr(resp, "status", resp.getcode()))
            resp_headers = {str(k): str(v) for k, v in resp.headers.items()}
            if 300 <= status_code < 400:
                raise PaymosRedirectError(status_code)
            data = _read_bounded_bytes(resp, resp_headers, MAX_RESPONSE_BYTES, deadline)
            return HttpResponse(status=status_code, body=data, headers=resp_headers)
    except HTTPError as err:
        try:
            status_code = int(err.code)
            err_headers = {str(k): str(v) for k, v in err.headers.items()} if err.headers else {}
            if 300 <= status_code < 400:
                raise PaymosRedirectError(status_code) from None
            data = _read_bounded_bytes(err, err_headers, MAX_RESPONSE_BYTES, deadline)
            return HttpResponse(status=status_code, body=data, headers=err_headers)
        finally:
            try:
                err.close()
            except Exception:
                pass
    except URLError as err:
        if isinstance(err.reason, PaymosCiError):
            raise err.reason from None
        raise


def _is_safe_method(method: str) -> bool:
    return method in ("GET", "HEAD", "OPTIONS")


def _should_retry_status(method: str, status: int) -> bool:
    if method == "POST":
        return status == 429
    if _is_safe_method(method):
        return status == 429 or (500 <= status <= 599)
    return False


class PaymosClient:
    """Zero-dependency HTTPS-only client pinned to https://api.paymos.io."""

    def __init__(
        self,
        *,
        api_key: Optional[str] = None,
        api_secret: Optional[str] = None,
        base_url: str = API_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        transport: TransportFn = default_http_transport,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        _allow_insecure_loopback: bool = False,
    ) -> None:
        self.base_url = normalize_base_url(base_url, _allow_insecure_loopback=_allow_insecure_loopback)
        self._base_origin = urlsplit(self.base_url)
        self._allow_insecure_loopback = bool(_allow_insecure_loopback)

        self._api_key: Optional[str] = None
        self._api_secret: Optional[str] = None
        self._key_type: Optional[str] = None
        self._environment: Optional[str] = None

        if api_key is not None or api_secret is not None:
            clean_key, key_type, env = validate_api_key(api_key)
            clean_secret = validate_api_secret(api_secret, env)
            self._api_key = clean_key
            self._api_secret = clean_secret
            self._key_type = key_type
            self._environment = env

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or not (MIN_TIMEOUT_SECONDS <= timeout_seconds <= MAX_TIMEOUT_SECONDS)
        ):
            raise PaymosConfigurationError(
                f"timeout_seconds must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}."
            )
        self._timeout_seconds = float(timeout_seconds)
        self._max_retries = max(0, int(max_retries))
        self._base_delay_seconds = max(0.0, float(base_delay_seconds))
        self._transport = transport
        self._clock = clock
        self._sleep = sleep

    @property
    def key_type(self) -> Optional[str]:
        return self._key_type

    @property
    def environment(self) -> Optional[str]:
        return self._environment

    def _secrets(self) -> tuple[str, ...]:
        return tuple(s for s in (self._api_secret, self._api_key) if s)

    def request_json(
        self,
        method: str,
        path: str,
        *,
        query: Optional[Union[Mapping[str, Any], str]] = None,
        payload: Optional[Mapping[str, Any]] = None,
        authenticated: bool = True,
    ) -> Any:
        """Execute a signed (or unauthenticated) request strictly on the pinned API origin."""
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosConfigurationError("HTTP method must be an ASCII alphabetic token.")
        upper_method = method.upper()
        secret_tuple = self._secrets()

        try:
            clean_path = validate_request_path(path)
            query_str = normalize_raw_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosConfigurationError(str(exc), secret_values=secret_tuple) from None

        body_bytes: Optional[bytes] = None
        if payload is not None:
            if not isinstance(payload, Mapping):
                raise PaymosConfigurationError("Request payload must be a JSON object mapping or None.")
            try:
                body_bytes = json.dumps(
                    payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False
                ).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise PaymosConfigurationError(
                    "Request payload could not be serialized to strict JSON.", secret_values=secret_tuple
                ) from exc

        url = f"{self.base_url}{clean_path}{query_str}"
        parsed_url = urlsplit(url)
        allowed_schemes = ("https", "http") if self._allow_insecure_loopback else ("https",)
        if (
            parsed_url.scheme not in allowed_schemes
            or parsed_url.scheme != self._base_origin.scheme
            or parsed_url.netloc != self._base_origin.netloc
        ):
            raise PaymosSecurityError("Constructed URL diverged from pinned API origin.", code="invalid_api_origin")

        for attempt in range(self._max_retries + 1):
            headers: dict[str, str] = {
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "User-Agent": USER_AGENT,
            }
            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            if authenticated:
                if not self._api_key or not self._api_secret:
                    raise PaymosConfigurationError("Authenticated request requires api_key and api_secret.")
                ts = int(self._clock())
                signed = sign_request_headers(
                    api_key=self._api_key,
                    api_secret=self._api_secret,
                    timestamp=ts,
                    method=upper_method,
                    path=clean_path,
                    query=query_str,
                    body=body_bytes if body_bytes is not None else b"",
                )
                headers["Authorization"] = signed.authorization
                headers[REQUEST_TIMESTAMP_HEADER] = signed.timestamp

            try:
                response = self._transport(
                    upper_method,
                    url,
                    headers,
                    body_bytes,
                    self._timeout_seconds,
                    self._allow_insecure_loopback,
                )
            except (PaymosRedirectError, PaymosResponseTooLargeError, PaymosSecurityError):
                raise
            except (URLError, OSError, TimeoutError, http.client.HTTPException) as exc:
                if _is_safe_method(upper_method) and attempt < self._max_retries:
                    delay = min(self._base_delay_seconds * (2**attempt), MAX_RETRY_DELAY_SECONDS)
                    if delay > 0:
                        self._sleep(delay)
                    continue
                raise PaymosCiError(
                    f"Paymos API transport error ({type(exc).__name__}).",
                    code="transport_error",
                    secret_values=secret_tuple,
                ) from None

            if 300 <= response.status < 400:
                raise PaymosRedirectError(response.status, secret_values=secret_tuple)

            if _should_retry_status(upper_method, response.status) and attempt < self._max_retries:
                retry_after = parse_retry_after_seconds(
                    response.headers, now=self._clock(), max_delay_seconds=MAX_RETRY_DELAY_SECONDS
                )
                backoff = min(self._base_delay_seconds * (2**attempt), MAX_RETRY_DELAY_SECONDS)
                delay = min(max(backoff, retry_after or 0.0), MAX_RETRY_DELAY_SECONDS)
                if delay > 0:
                    self._sleep(delay)
                continue

            if not (200 <= response.status < 300):
                body_text = response.body.decode("utf-8", errors="replace")
                raise PaymosApiError(
                    response.status, body_text, response.headers, secret_values=secret_tuple
                )

            if not response.body:
                return {}
            try:
                return parse_safe_json(response.body)
            except PaymosWebhookPayloadError:
                raise PaymosCiError(
                    "Paymos API returned malformed JSON.",
                    code="invalid_api_json",
                    secret_values=secret_tuple,
                ) from None

        raise PaymosCiError("Paymos API request exhausted retries.", code="retry_exhausted", secret_values=secret_tuple)


# ---------------------------------------------------------------------------
# Three CI/CD component action runners
# ---------------------------------------------------------------------------


def run_verify_webhook(
    *,
    payload_file: str,
    signature_header: str,
    secrets_tuple: Sequence[str],
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    ignore_timestamp: bool = False,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    expected_event_type: Optional[str] = None,
    require_canonical_event_type: bool = True,
    now_seconds: Optional[int] = None,
) -> dict[str, Any]:
    """Run offline Paymos X-Webhook-Signature verification against a payload file."""
    if expected_event_type:
        if require_canonical_event_type:
            if not is_webhook_event_type(expected_event_type):
                raise PaymosConfigurationError(
                    f"expected_event_type must be one of the 18 canonical Paymos events, got {expected_event_type!r}."
                )
        elif not isinstance(expected_event_type, str) or not _SAFE_ID_RE.fullmatch(expected_event_type):
            raise PaymosConfigurationError(
                "expected_event_type must be a safe non-empty ASCII identifier."
            )
    raw_bytes = read_bounded_regular_file(payload_file, max_body_bytes)
    event, verified = parse_webhook_event(
        raw_bytes,
        signature_header,
        secrets_tuple,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        ignore_timestamp=ignore_timestamp,
        expected_event_type=expected_event_type or None,
        require_canonical_event_type=require_canonical_event_type,
    )
    return {
        "ok": True,
        "action": "verify-webhook",
        "event_id": event["event_id"],
        "event_type": event["event_type"],
        "version": event["version"],
        "occurred_at": event["occurred_at"],
        "timestamp": verified.timestamp,
        "skew_seconds": verified.skew_seconds,
        "signature_count": verified.signature_count,
        "matched_signature_index": verified.matched_index,
        "matched_secret_index": verified.matched_secret_index,
        "body_bytes": len(raw_bytes),
        "timestamp_checked": not ignore_timestamp,
    }


def run_check_time(
    *,
    api_key: Optional[str] = None,
    api_secret: Optional[str] = None,
    require_auth: bool = True,
    verify_credentials: bool = True,
    max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    base_url: str = API_BASE_URL,
    transport: TransportFn = default_http_transport,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    _allow_insecure_loopback: bool = False,
) -> dict[str, Any]:
    """Run signed GET /v1/time connectivity, credential verification, and runner clock-skew check."""
    if (
        isinstance(max_clock_skew_seconds, bool)
        or not isinstance(max_clock_skew_seconds, int)
        or not (MIN_CLOCK_SKEW_SECONDS <= max_clock_skew_seconds <= MAX_CLOCK_SKEW_SECONDS)
    ):
        raise PaymosConfigurationError(
            f"max_clock_skew_seconds must be between {MIN_CLOCK_SKEW_SECONDS} and {MAX_CLOCK_SKEW_SECONDS}."
        )

    has_key = bool(api_key)
    has_secret = bool(api_secret)
    if require_auth and not (has_key and has_secret):
        raise PaymosConfigurationError(
            "check-time with require_auth=true requires both API key and API secret environment variables."
        )
    if has_key != has_secret:
        raise PaymosConfigurationError(
            "Both API key and API secret must be configured together for signed requests."
        )

    signed_request = has_key and has_secret
    attempt_timing: dict[str, float] = {}

    def _timed_transport(
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Optional[bytes],
        timeout: float,
        allow_loopback: bool,
    ) -> HttpResponse:
        t0 = clock()
        resp = transport(method, url, headers, body, timeout, allow_loopback)
        t1 = clock()
        if urlsplit(url).path == "/v1/time":
            attempt_timing["before"] = t0
            attempt_timing["after"] = t1
        return resp

    client = PaymosClient(
        api_key=api_key if signed_request else None,
        api_secret=api_secret if signed_request else None,
        base_url=base_url,
        timeout_seconds=timeout_seconds,
        transport=_timed_transport,
        clock=clock,
        sleep=sleep,
        _allow_insecure_loopback=_allow_insecure_loopback,
    )

    fallback_before = clock()
    payload = client.request_json("GET", "/v1/time", authenticated=signed_request)
    fallback_after = clock()
    before = attempt_timing.get("before", fallback_before)
    after = attempt_timing.get("after", fallback_after)

    if not isinstance(payload, dict):
        raise PaymosCiError("GET /v1/time returned a non-object JSON payload.", code="invalid_time_response")
    server_time = payload.get("server_time")
    if isinstance(server_time, bool) or not isinstance(server_time, int) or server_time <= 0:
        raise PaymosCiError(
            "GET /v1/time response did not include a positive integer 'server_time'.",
            code="invalid_time_response",
        )

    runner_time = int(round((before + after) / 2.0))
    skew_seconds = abs(runner_time - server_time)
    rtt_ms = max(0, int(round((after - before) * 1000.0)))

    if skew_seconds > max_clock_skew_seconds:
        raise PaymosClockSkewError(
            f"CI runner clock skew ({skew_seconds}s) exceeds max_clock_skew_seconds "
            f"({max_clock_skew_seconds}s); server_time={server_time}, runner_time={runner_time}.",
            code="clock_skew_exceeded",
        )

    credential_probe: dict[str, Any]
    if signed_request and verify_credentials:
        if client.key_type == "payment":
            probe_endpoint = "GET /v1/invoices?limit=1"
            client.request_json("GET", "/v1/invoices", query={"limit": 1}, authenticated=True)
        else:
            probe_endpoint = "GET /v1/balances"
            client.request_json("GET", "/v1/balances", authenticated=True)
        credential_probe = {
            "verified": True,
            "key_type": client.key_type,
            "environment": client.environment,
            "endpoint": probe_endpoint,
        }
    else:
        credential_probe = {
            "verified": False,
            "key_type": client.key_type,
            "environment": client.environment,
            "endpoint": None,
        }

    return {
        "ok": True,
        "action": "check-time",
        "base_url": client.base_url,
        "signed_time_request": signed_request,
        "server_time": server_time,
        "runner_time": runner_time,
        "skew_seconds": skew_seconds,
        "max_clock_skew_seconds": max_clock_skew_seconds,
        "rtt_ms": rtt_ms,
        "credential_probe": credential_probe,
    }


def _validate_project_id(project_id: str) -> str:
    if not isinstance(project_id, str) or not _PROJECT_ID_RE.fullmatch(project_id):
        raise PaymosConfigurationError("project_id must be a valid Paymos project identifier starting with 'prj_'.")
    return project_id


def _validate_network_input(network: Optional[str]) -> Optional[str]:
    if not network:
        return None
    upper = network.strip().upper()
    if upper == "TRON":
        raise PaymosConfigurationError("Unsupported network 'tron'. Paymos uses canonical network code 'TRC20'.")
    if not is_deposit_network(upper):
        raise PaymosConfigurationError(
            f"Unsupported deposit network {network!r}. Supported: {', '.join(DEPOSIT_NETWORKS)}."
        )
    return upper


def _validate_token_input(token: Optional[str]) -> Optional[str]:
    if not token:
        return None
    upper = token.strip().upper()
    if not is_crypto_asset(upper):
        raise PaymosConfigurationError(
            f"Unsupported settlement asset {token!r}. Supported: {', '.join(CRYPTO_ASSETS)}."
        )
    return upper


def _validate_external_order_id(
    external_order_id: Optional[str],
    env: Mapping[str, str],
    clock: Callable[[], float],
) -> str:
    if external_order_id:
        if (
            not isinstance(external_order_id, str)
            or not external_order_id.strip()
            or len(external_order_id) > 128
            or _CTRL_SINGLELINE_RE.search(external_order_id)
        ):
            raise PaymosConfigurationError("external_order_id must be 1-128 printable characters.")
        if external_order_id.lower().startswith("wgt_"):
            raise PaymosConfigurationError("external_order_id must not start with reserved prefix 'wgt_'.")
        return external_order_id
    job_id = re.sub(r"[^A-Za-z0-9_-]", "", env.get("CI_JOB_ID", "local"))[:24] or "local"
    return f"gl-smoke-{job_id}-{int(clock())}-{secrets.token_hex(4)}"


def _validate_server_payment_url(invoice: Mapping[str, Any], stage_label: str) -> Optional[str]:
    payment_url = invoice.get("payment_url")
    if payment_url is None:
        return None
    try:
        return validate_checkout_url(payment_url)
    except PaymosConfigurationError as exc:
        raise PaymosSecurityError(
            f"Refused {stage_label} response: invalid payment_url ({exc.message})",
            code="invalid_checkout_url",
        ) from None


def run_sandbox_smoke(
    *,
    api_key: str,
    api_secret: str,
    project_id: str,
    amount: str = "10.00",
    currency: str = "USD",
    token: Optional[str] = None,
    network: Optional[str] = None,
    external_order_id: Optional[str] = None,
    simulate_payment: bool = False,
    simulate_stage: str = "paid",
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    env: Optional[Mapping[str, str]] = None,
    base_url: str = API_BASE_URL,
    transport: TransportFn = default_http_transport,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    _allow_insecure_loopback: bool = False,
) -> dict[str, Any]:
    """Run fail-closed Paymos Sandbox invoice smoke test (requires pk_test_* + sk_test_*)."""
    validated_key, validated_secret = validate_sandbox_credentials(api_key, api_secret)
    validated_project_id = _validate_project_id(project_id)
    if not isinstance(currency, str) or not is_supported_currency(currency):
        raise PaymosConfigurationError(
            f"Unsupported currency {currency!r}; expected one of Paymos's 45 ISO 4217 fiat currencies "
            "or 5 settlement assets (USDT, USDC, USD1, DAI, XAUT)."
        )
    validated_currency = currency.strip().upper()
    try:
        validated_amount = validate_currency_amount(amount, validated_currency)
    except ValueError as exc:
        raise PaymosConfigurationError(str(exc)) from None

    validated_token = _validate_token_input(token)
    validated_network = _validate_network_input(network)
    if simulate_stage not in SIMULATE_INVOICE_STAGES:
        raise PaymosConfigurationError(
            f"Unsupported simulate_stage {simulate_stage!r}. Allowed: {', '.join(SIMULATE_INVOICE_STAGES)}."
        )
    order_id = _validate_external_order_id(external_order_id, env or {}, clock)

    client = PaymosClient(
        api_key=validated_key,
        api_secret=validated_secret,
        base_url=base_url,
        timeout_seconds=timeout_seconds,
        transport=transport,
        clock=clock,
        sleep=sleep,
        _allow_insecure_loopback=_allow_insecure_loopback,
    )

    create_payload: dict[str, Any] = {
        "project_id": validated_project_id,
        "amount": validated_amount,
        "currency": validated_currency,
        "external_order_id": order_id,
    }
    if is_crypto_asset(validated_currency) and validated_network is not None:
        create_payload["network"] = validated_network

    created = client.request_json("POST", "/v1/invoices", payload=create_payload)
    if not isinstance(created, dict):
        raise PaymosCiError("POST /v1/invoices returned a non-object response.", code="invalid_invoice_response")
    if created.get("is_test") is not True:
        raise PaymosSecurityError(
            "Refused API response: invoice did not report is_test=true (Sandbox safety invariant violated).",
            code="non_sandbox_invoice",
        )
    invoice_id = created.get("invoice_id")
    if not isinstance(invoice_id, str) or not _INVOICE_ID_RE.fullmatch(invoice_id):
        raise PaymosCiError(
            "POST /v1/invoices did not return a valid 'inv_*' invoice_id.", code="invalid_invoice_response"
        )
    _validate_server_payment_url(created, "POST /v1/invoices")

    current_invoice = created
    confirmed_token: Optional[str] = None
    confirmed_network: Optional[str] = None

    if simulate_payment:
        if simulate_stage != "cancel" and current_invoice.get("status") == "awaiting_client":
            confirmed_token = validated_token or (
                validated_currency if is_crypto_asset(validated_currency) else "USDT"
            )
            default_network = "TRC20" if confirmed_token == "USDT" else "ERC20"
            confirmed_network = validated_network or default_network
            confirmed = client.request_json(
                "POST",
                f"/v1/invoices/{encode_path_segment(invoice_id, 'invoice_id')}/confirm-payment",
                payload={"currency": confirmed_token, "network": confirmed_network},
            )
            if not isinstance(confirmed, dict) or confirmed.get("is_test") is not True:
                raise PaymosSecurityError(
                    "Refused confirm-payment response: invoice did not report is_test=true.",
                    code="non_sandbox_invoice",
                )
            _validate_server_payment_url(confirmed, "confirm-payment")
            current_invoice = confirmed

        simulated = client.request_json(
            "POST",
            f"/v1/sandbox/invoices/{encode_path_segment(invoice_id, 'invoice_id')}/simulate-payment",
            payload={"stage": simulate_stage},
        )
        if not isinstance(simulated, dict) or simulated.get("is_test") is not True:
            raise PaymosSecurityError(
                "Refused simulate-payment response: invoice did not report is_test=true.",
                code="non_sandbox_invoice",
            )
        _validate_server_payment_url(simulated, "simulate-payment")
        current_invoice = simulated

    fetched = client.request_json("GET", f"/v1/invoices/{encode_path_segment(invoice_id, 'invoice_id')}")
    if not isinstance(fetched, dict):
        raise PaymosCiError("GET /v1/invoices/{id} returned a non-object response.", code="invalid_invoice_response")
    if fetched.get("is_test") is not True:
        raise PaymosSecurityError(
            "Refused GET invoice response: invoice did not report is_test=true.",
            code="non_sandbox_invoice",
        )
    if fetched.get("invoice_id") != invoice_id:
        raise PaymosCiError("GET /v1/invoices/{id} returned a mismatched invoice_id.", code="invoice_id_mismatch")

    payment_url = _validate_server_payment_url(fetched, "GET /v1/invoices/{id}")

    final_status = str(fetched.get("status", ""))
    if simulate_payment:
        expected_statuses = EXPECTED_SIMULATED_STATUSES[simulate_stage]
        if final_status not in expected_statuses:
            raise PaymosCiError(
                f"Simulated Sandbox invoice {invoice_id} ended in unexpected status {final_status!r} "
                f"(expected {', '.join(expected_statuses)}).",
                code="unexpected_invoice_status",
            )

    payment_obj = fetched.get("payment") if isinstance(fetched.get("payment"), dict) else {}
    return {
        "ok": True,
        "action": "sandbox-smoke",
        "base_url": client.base_url,
        "invoice_id": invoice_id,
        "project_id": validated_project_id,
        "external_order_id": order_id,
        "status": final_status,
        "is_final": bool(fetched.get("is_final", False)),
        "is_test": True,
        "amount": validated_amount,
        "currency": validated_currency,
        "payment_token": payment_obj.get("currency") or confirmed_token,
        "payment_network": payment_obj.get("network") or confirmed_network or validated_network,
        "payment_url": payment_url,
        "simulated": simulate_payment,
        "simulate_stage": simulate_stage if simulate_payment else None,
    }


# ---------------------------------------------------------------------------
# GitLab CI environment-variable runner (PAYMOS_CI_*)
# ---------------------------------------------------------------------------


def validate_env_var_name(name: str, option_label: str) -> str:
    """Validate a POSIX env var name and forbid raw Paymos credentials passed as env names."""
    if not isinstance(name, str) or not name:
        raise PaymosConfigurationError(f"{option_label} must specify a valid environment variable name.")
    lower = name.lower()
    if any(lower.startswith(prefix) for prefix in _CREDENTIAL_PREFIXES):
        raise PaymosConfigurationError(
            f"{option_label} must be an environment variable NAME, never a raw Paymos credential."
        )
    if not _ENV_VAR_NAME_RE.fullmatch(name):
        raise PaymosConfigurationError(
            f"{option_label} must be a valid POSIX environment variable name (A-Z, a-z, 0-9, _)."
        )
    return name


def _parse_bool(raw: Optional[str], default: bool, option_label: str) -> bool:
    if raw is None or raw == "":
        return default
    lower = raw.strip().lower()
    if lower in ("true", "1", "yes"):
        return True
    if lower in ("false", "0", "no"):
        return False
    raise PaymosConfigurationError(f"{option_label} must be a boolean ('true' or 'false').")


def _parse_int(raw: Optional[str], default: int, minimum: int, maximum: int, option_label: str) -> int:
    if raw is None or raw == "":
        return default
    trimmed = raw.strip()
    if not re.fullmatch(r"-?[0-9]+", trimmed, re.ASCII):
        raise PaymosConfigurationError(f"{option_label} must be an integer between {minimum} and {maximum}.")
    value = int(trimmed)
    if not (minimum <= value <= maximum):
        raise PaymosConfigurationError(f"{option_label} must be between {minimum} and {maximum}.")
    return value


def _get_ci_opt(env: Mapping[str, str], suffix: str) -> Optional[str]:
    val = env.get(f"PAYMOS_CI_{suffix}")
    if val is None or val == "":
        return None
    return val


def execute_ci(
    env: Mapping[str, str],
    *,
    transport: TransportFn = default_http_transport,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    base_url: str = API_BASE_URL,
    _allow_insecure_loopback: bool = False,
) -> tuple[int, dict[str, Any], list[str]]:
    """Execute the GitLab CI component action from PAYMOS_CI_* environment variables."""
    collected_secrets: list[str] = []
    action = (_get_ci_opt(env, "ACTION") or "").strip()

    try:
        if action not in ("verify-webhook", "check-time", "sandbox-smoke"):
            raise PaymosConfigurationError(
                "PAYMOS_CI_ACTION must be one of: verify-webhook, check-time, sandbox-smoke."
            )

        _parse_bool(_get_ci_opt(env, "JSON_OUTPUT"), False, "json_output")

        if action == "verify-webhook":
            payload_file = _get_ci_opt(env, "PAYLOAD_FILE")
            if not payload_file:
                raise PaymosConfigurationError("verify-webhook requires 'payload_file'.")

            sig_literal = _get_ci_opt(env, "SIGNATURE_HEADER")
            sig_env_name = _get_ci_opt(env, "SIGNATURE_HEADER_ENV") or "PAYMOS_WEBHOOK_SIGNATURE"
            if sig_literal is not None:
                sig_header = sig_literal
            else:
                validated_sig_env = validate_env_var_name(sig_env_name, "signature_header_env")
                sig_header = env.get(validated_sig_env, "")
                if not sig_header:
                    raise PaymosConfigurationError(
                        f"Environment variable '{validated_sig_env}' referenced by signature_header_env is not set."
                    )

            secret_env_name = validate_env_var_name(
                _get_ci_opt(env, "WEBHOOK_SECRET_ENV") or "PAYMOS_WEBHOOK_SECRET",
                "webhook_secret_env",
            )
            primary_secret_raw = env.get(secret_env_name, "")
            if primary_secret_raw:
                collected_secrets.append(primary_secret_raw)
                collected_secrets.extend(item for item in primary_secret_raw.split(",") if item)
            if not primary_secret_raw:
                raise PaymosConfigurationError(
                    f"Environment variable '{secret_env_name}' referenced by webhook_secret_env is not set."
                )

            prev_secret_raw: Optional[str] = None
            prev_secret_env = _get_ci_opt(env, "PREVIOUS_SECRET_ENV")
            if prev_secret_env is not None:
                validated_prev_env = validate_env_var_name(prev_secret_env, "previous_secret_env")
                prev_secret_raw = env.get(validated_prev_env, "") or None
                if prev_secret_raw:
                    collected_secrets.append(prev_secret_raw)
                    collected_secrets.extend(item for item in prev_secret_raw.split(",") if item)

            secrets_tuple = collect_webhook_secrets(primary_secret_raw, prev_secret_raw)
            collected_secrets.extend(secrets_tuple)

            tolerance_seconds = _parse_int(
                _get_ci_opt(env, "TOLERANCE_SECONDS"),
                DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
                MIN_WEBHOOK_TOLERANCE_SECONDS,
                MAX_WEBHOOK_TOLERANCE_SECONDS,
                "tolerance_seconds",
            )
            ignore_timestamp = _parse_bool(_get_ci_opt(env, "IGNORE_TIMESTAMP"), False, "ignore_timestamp")
            max_body_bytes = _parse_int(
                _get_ci_opt(env, "MAX_BODY_BYTES"),
                DEFAULT_MAX_BODY_BYTES,
                MIN_BODY_BYTES,
                MAX_BODY_BYTES,
                "max_body_bytes",
            )
            expected_event_type = _get_ci_opt(env, "EXPECTED_EVENT_TYPE")
            require_canonical = _parse_bool(
                _get_ci_opt(env, "REQUIRE_CANONICAL_EVENT_TYPE"), True, "require_canonical_event_type"
            )

            summary = run_verify_webhook(
                payload_file=payload_file,
                signature_header=sig_header,
                secrets_tuple=secrets_tuple,
                tolerance_seconds=tolerance_seconds,
                ignore_timestamp=ignore_timestamp,
                max_body_bytes=max_body_bytes,
                expected_event_type=expected_event_type,
                require_canonical_event_type=require_canonical,
                now_seconds=int(clock()),
            )
            return 0, redact_structure(summary, collected_secrets), collected_secrets

        timeout_seconds = _parse_int(
            _get_ci_opt(env, "TIMEOUT_SECONDS"),
            DEFAULT_TIMEOUT_SECONDS,
            MIN_TIMEOUT_SECONDS,
            MAX_TIMEOUT_SECONDS,
            "timeout_seconds",
        )

        if action == "check-time":
            require_auth = _parse_bool(_get_ci_opt(env, "REQUIRE_AUTH"), True, "require_auth")
            verify_credentials = _parse_bool(_get_ci_opt(env, "VERIFY_CREDENTIALS"), True, "verify_credentials")
            max_clock_skew = _parse_int(
                _get_ci_opt(env, "MAX_CLOCK_SKEW_SECONDS"),
                DEFAULT_MAX_CLOCK_SKEW_SECONDS,
                MIN_CLOCK_SKEW_SECONDS,
                MAX_CLOCK_SKEW_SECONDS,
                "max_clock_skew_seconds",
            )
            api_key_env = validate_env_var_name(
                _get_ci_opt(env, "API_KEY_ENV") or "PAYMOS_API_KEY", "api_key_env"
            )
            api_secret_env = validate_env_var_name(
                _get_ci_opt(env, "API_SECRET_ENV") or "PAYMOS_API_SECRET", "api_secret_env"
            )
            api_key = env.get(api_key_env, "") or None
            api_secret = env.get(api_secret_env, "") or None
            if api_key:
                collected_secrets.append(api_key)
            if api_secret:
                collected_secrets.append(api_secret)

            summary = run_check_time(
                api_key=api_key,
                api_secret=api_secret,
                require_auth=require_auth,
                verify_credentials=verify_credentials,
                max_clock_skew_seconds=max_clock_skew,
                timeout_seconds=timeout_seconds,
                base_url=base_url,
                transport=transport,
                clock=clock,
                sleep=sleep,
                _allow_insecure_loopback=_allow_insecure_loopback,
            )
            return 0, redact_structure(summary, collected_secrets), collected_secrets

        # sandbox-smoke
        api_key_env = validate_env_var_name(
            _get_ci_opt(env, "API_KEY_ENV") or "PAYMOS_API_KEY", "api_key_env"
        )
        api_secret_env = validate_env_var_name(
            _get_ci_opt(env, "API_SECRET_ENV") or "PAYMOS_API_SECRET", "api_secret_env"
        )
        api_key = env.get(api_key_env, "")
        api_secret = env.get(api_secret_env, "")
        if api_key:
            collected_secrets.append(api_key)
        if api_secret:
            collected_secrets.append(api_secret)

        project_id_literal = _get_ci_opt(env, "PROJECT_ID")
        if project_id_literal is not None:
            project_id = project_id_literal
        else:
            project_id_env = validate_env_var_name(
                _get_ci_opt(env, "PROJECT_ID_ENV") or "PAYMOS_PROJECT_ID", "project_id_env"
            )
            project_id = env.get(project_id_env, "")

        summary = run_sandbox_smoke(
            api_key=api_key,
            api_secret=api_secret,
            project_id=project_id,
            amount=_get_ci_opt(env, "AMOUNT") or "10.00",
            currency=_get_ci_opt(env, "CURRENCY") or "USD",
            token=_get_ci_opt(env, "TOKEN"),
            network=_get_ci_opt(env, "NETWORK"),
            external_order_id=_get_ci_opt(env, "EXTERNAL_ORDER_ID"),
            simulate_payment=_parse_bool(_get_ci_opt(env, "SIMULATE_PAYMENT"), False, "simulate_payment"),
            simulate_stage=_get_ci_opt(env, "SIMULATE_STAGE") or "paid",
            timeout_seconds=timeout_seconds,
            env=env,
            base_url=base_url,
            transport=transport,
            clock=clock,
            sleep=sleep,
            _allow_insecure_loopback=_allow_insecure_loopback,
        )
        return 0, redact_structure(summary, collected_secrets), collected_secrets

    except PaymosCiError as exc:
        problem = exc.to_problem_dict(collected_secrets)
        problem["ok"] = False
        problem["action"] = action or "unknown"
        return exc.exit_code, problem, collected_secrets
    except Exception:
        # Fail closed: never leak raw unexpected exception messages or stack traces.
        problem = {
            "ok": False,
            "action": action or "unknown",
            "type": f"{ERROR_DOCS_BASE_URL}#internal_error",
            "title": "Internal Paymos CI Error",
            "code": "internal_error",
            "detail": "An unexpected internal error occurred while executing Paymos CI.",
        }
        return 1, problem, collected_secrets


def _format_human_summary(summary: Mapping[str, Any]) -> str:
    action = summary.get("action", "unknown")
    if not summary.get("ok"):
        return (
            f"[paymos-ci] FAIL ({action}) [{summary.get('code', 'error')}]: "
            f"{summary.get('detail', 'Execution failed.')}"
        )
    if action == "verify-webhook":
        return (
            f"[paymos-ci] OK (verify-webhook): event_id={summary['event_id']} "
            f"event_type={summary['event_type']} version={summary['version']} "
            f"skew={summary['skew_seconds']}s bytes={summary['body_bytes']}"
        )
    if action == "check-time":
        probe = summary.get("credential_probe") or {}
        auth_state = (
            f"verified ({probe.get('key_type')}/{probe.get('environment')})"
            if probe.get("verified")
            else ("signed" if summary.get("signed_time_request") else "anonymous")
        )
        return (
            f"[paymos-ci] OK (check-time): server_time={summary['server_time']} "
            f"runner_time={summary['runner_time']} skew={summary['skew_seconds']}s "
            f"(max {summary['max_clock_skew_seconds']}s) rtt={summary['rtt_ms']}ms auth={auth_state}"
        )
    if action == "sandbox-smoke":
        return (
            f"[paymos-ci] OK (sandbox-smoke): invoice_id={summary['invoice_id']} "
            f"status={summary['status']} is_test={summary['is_test']} "
            f"amount={summary['amount']} {summary['currency']}"
        )
    return f"[paymos-ci] OK ({action})"


def main(
    env: Optional[Mapping[str, str]] = None,
    *,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    """CLI entrypoint for GitLab CI/CD component jobs."""
    active_env = os.environ if env is None else env
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr

    try:
        json_output = _parse_bool(_get_ci_opt(active_env, "JSON_OUTPUT"), False, "json_output")
    except PaymosConfigurationError:
        json_output = False

    exit_code, payload, collected_secrets = execute_ci(active_env)
    safe_payload = redact_structure(payload, collected_secrets)

    if exit_code == 0:
        if json_output:
            out_stream.write(json.dumps(safe_payload, ensure_ascii=False) + "\n")
        else:
            out_stream.write(redact_secrets(_format_human_summary(safe_payload), collected_secrets) + "\n")
    else:
        if json_output:
            err_stream.write(json.dumps(safe_payload, ensure_ascii=False) + "\n")
        else:
            err_stream.write(redact_secrets(_format_human_summary(safe_payload), collected_secrets) + "\n")
            err_stream.write(json.dumps(safe_payload, ensure_ascii=False) + "\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
