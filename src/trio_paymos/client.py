"""Idiomatic Trio structured-concurrency async client for Paymos Merchant API v1.

Security & concurrency guarantees:
- Built on real ``httpx.AsyncClient`` wrapped with Trio ``trio.fail_after``
  cancellation scopes and ``await trio.sleep`` backoff (zero ``asyncio`` calls;
  cleanly propagates ``trio.Cancelled`` and works seamlessly with ``trio.testing.MockClock``).
- Locked single API origin ``https://api.paymos.io`` for both Production and
  Sandbox (canonical ``http://127.0.0.1[:port]``, ``http://localhost[:port]``,
  and ``http://[::1][:port]`` require strict ``bool`` ``allow_loopback_http=True``).
- ``follow_redirects=False``, ``trust_env=False``, TLS 1.2+ with hostname
  verification, cookies cleared after every request, and immediate ``PaymosRedirectError``
  (subclass of :class:`PaymosHttpError`) on any HTTP 3xx before reading body bytes.
- Streaming ``<= 1 MiB`` raw wire byte cap plus bounded ``zlib`` decompression
  (defeating gzip/deflate decompression bombs).
- Strict RFC 8259 JSON parsing rejecting ``NaN``, ``Infinity``, BOM, duplicate
  keys, lone surrogates, depth > 32, oversized numbers, and non-finite floats.
- RFC 9457 :class:`ProblemDetails` errors keeping top-level ``code`` and ``field``
  authoritative (never promoting field errors) with O(N) secret redaction on every
  exception message and header.
"""

from __future__ import annotations

import json
import math
import re
import ssl
import time
import zlib
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, Overflow, localcontext
from typing import Any
from urllib.parse import urlsplit

import httpx
import trio

from .catalog import (
    API_BASE_URL,
    DEFAULT_MAX_PAGES,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    DEPOSIT_ONLY_NETWORKS,
    INVOICE_CREATE_ALLOWED_FIELDS,
    INVOICE_STATUSES,
    LATE_PAYMENT_ALLOWED_STATUSES,
    MAX_UNIX_TIMESTAMP,
    PAYMENT_CHANNEL_CREATE_ALLOWED_FIELDS,
    PAYMENT_CHANNEL_STATUSES,
    USER_AGENT,
    WITHDRAWAL_CREATE_ALLOWED_FIELDS,
    WITHDRAWAL_STATUSES,
    build_refund_payload as _build_refund_payload_core,
    encode_path_segment,
    format_amount_for_currency,
    is_crypto_currency,
    is_deposit_network,
    is_invoice_status,
    is_payment_channel_network,
    is_supported_currency,
    is_valid_decimal_amount,
    is_valid_non_negative_decimal_amount,
    is_withdrawal_network,
    validate_api_base_url,
    validate_api_path,
    validate_hosted_checkout_url,
    validate_payment_channel_deposit_id,
    validate_payment_channel_id,
    validate_payment_channel_network,
    validate_prefixed_invoice_id,
    validate_project_id,
    validate_withdrawal_id,
    validate_withdrawal_network,
)
from .problem import (
    _SENSITIVE_HEADER_RE,
    ProblemDetails,
    parse_problem_details_or_fallback,
)
from .redactor import (
    KeyEnvironment,
    KeyRole,
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
    sanitize_for_display,
    validate_credential_pair,
)
from .signer import (
    canonicalize_query,
    is_unsigned_route,
    parse_retry_after_seconds,
    sign_request,
    utf16_len,
    validate_key_for_route,
)
from .webhook import WebhookError, strict_json_loads

__all__ = (
    "DEFAULT_BASE_DELAY_SECONDS",
    "DEFAULT_MAX_RETRIES",
    "MAX_ALLOWED_PAGES",
    "MAX_RETRY_DELAY_SECONDS",
    "MAX_SERVER_TIME_SECONDS",
    "MIN_SERVER_TIME_SECONDS",
    "PaymosApiError",
    "PaymosAuthError",
    "PaymosConfigurationError",
    "PaymosError",
    "PaymosHttpError",
    "PaymosRedirectError",
    "PaymosResponseTooLargeError",
    "PaymosTimeoutError",
    "PaymosTrioClient",
    "PaymosValidationError",
    "build_invoice_payload",
    "build_payment_channel_payload",
    "build_refund_payload",
    "build_withdrawal_payload",
    "validate_balances_response",
)

DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_DELAY_SECONDS = 0.150
MAX_RETRY_DELAY_SECONDS = 30.0
MAX_ALLOWED_PAGES = 1000
_STREAM_CHUNK_BYTES = 8192

MIN_SERVER_TIME_SECONDS = 1_577_836_800  # 2020-01-01T00:00:00Z
MAX_SERVER_TIME_SECONDS = 4_102_444_800  # 2100-01-01T00:00:00Z
_MAX_LIST_UNIX_TIMESTAMP = 253_402_300_799  # 9999-12-31T23:59:59Z (MerchantListQueryParser.cs)
_PAYMENT_CHANNEL_ALLOWED_FLOAT_KEYS = frozenset({"applied_fee_percent", "customer_fee_percent"})
_DEPOSIT_DECIMAL_AMOUNT_FIELDS = ("gross", "fee", "net")

_MAX_INT32 = 2_147_483_647
_MAX_CLIENT_ID_UTF16 = 200
_MAX_PRODUCT_TITLE_SCALARS = 200
_MAX_PRODUCT_DESCRIPTION_SCALARS = 2000
_MAX_CANCEL_REASON_UTF16 = 500
_MAX_WITHDRAWAL_ORDER_ID_UTF16 = 200
_PRODUCT_ALLOWED_FIELDS = frozenset({"title", "quantity", "unit_amount", "description"})
_SIMULATE_INVOICE_STAGES = frozenset({"paid", "overpaid", "underpay", "cancel", "paid_late"})
_SIMULATE_DEPOSIT_STAGES = frozenset({"confirming", "reorged", "confirmed"})
_SIMULATE_REFUND_STATUSES = frozenset({"completed", "failed", "cancelled"})

_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+\Z", re.ASCII)
_CURRENCY_CODE_RE = re.compile(r"^[A-Z0-9]{2,16}\Z", re.ASCII)
_RFC3339_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?(?:([Zz])|([+-])([0-9]{2}):([0-9]{2}))\Z",
    re.ASCII,
)
_INVOICE_STATUS_SET = frozenset(INVOICE_STATUSES)
_WITHDRAWAL_STATUS_SET = frozenset(WITHDRAWAL_STATUSES)
_PAYMENT_CHANNEL_STATUS_SET = frozenset(PAYMENT_CHANNEL_STATUSES)
_DEPOSIT_ONLY_SET = frozenset(DEPOSIT_ONLY_NETWORKS)
_X_HEADER_PREFIX = "x-"
_FORBIDDEN_CLIENT_HEADERS = frozenset(
    {
        "authorization",
        "x-request-timestamp",
        "cookie",
        "proxy-authorization",
        "host",
        f"{_X_HEADER_PREFIX}api-key",
        "x-webhook-signature",
        "content-length",
        "transfer-encoding",
    }
)


class PaymosError(Exception):
    """Base exception for all ``trio-paymos`` errors (always secret-redacted and display-sanitized)."""

    def __init__(self, message: str, *, secrets: Sequence[str] = ()) -> None:
        self._safe_message = sanitize_for_display(str(message), secrets)
        super().__init__(self._safe_message)

    def __str__(self) -> str:
        return self._safe_message

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self._safe_message!r})"


class PaymosConfigurationError(PaymosError):
    """Raised when client configuration, origin, or transport security invariants fail."""


class PaymosValidationError(PaymosConfigurationError):
    """Raised when request arguments, IDs, currencies, networks, or payloads fail validation."""


class PaymosAuthError(PaymosError):
    """Raised when an API key role or environment does not match the target Paymos route."""


class PaymosTimeoutError(PaymosError):
    """Raised when a Paymos API request exceeds its Trio wall-clock cancellation scope."""


class PaymosResponseTooLargeError(PaymosError):
    """Raised when an upstream HTTP response exceeds ``max_response_bytes``."""


class PaymosHttpError(PaymosError):
    """Represents a rejected HTTP response (3xx redirect or 4xx/5xx RFC 9457 error) from Paymos."""

    def __init__(
        self,
        status: int,
        raw_body: str = "",
        headers: Mapping[str, str] | None = None,
        *,
        secrets: Sequence[str] = (),
        message_override: str | None = None,
    ) -> None:
        self.status = status
        safe_headers: dict[str, str] = {}
        for k, v in (headers or {}).items():
            lower_k = str(k).lower()
            if _SENSITIVE_HEADER_RE.fullmatch(lower_k):
                continue
            safe_headers[lower_k] = redact_secrets(str(v), secrets)
        self.headers: dict[str, str] = safe_headers

        if 400 <= status <= 599:
            self.problem: ProblemDetails | None = parse_problem_details_or_fallback(
                status,
                raw_body,
                secrets=secrets,
            )
            self.code: str | None = self.problem.code
            self.field: str | None = self.problem.field
            self.title: str = self.problem.title
            self.detail: str = self.problem.detail
            self.trace_id: str | None = self.problem.trace_id
            self.errors = self.problem.errors
            summary = message_override or self.problem.to_safe_summary()
        else:
            self.problem = None
            self.code = "unexpected_redirect" if (300 <= status <= 399) else "unexpected_http_status"
            self.field = None
            self.title = f"HTTP {status}"
            self.detail = message_override or f"Paymos API returned unexpected HTTP status {status}."
            self.trace_id = None
            self.errors = ()
            summary = self.detail

        super().__init__(summary, secrets=secrets)

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(status={self.status!r}, "
            f"code={self.code!r}, detail={self.detail!r})"
        )

    @property
    def retry_after_seconds(self) -> float | None:
        return parse_retry_after_seconds(self.headers)


class PaymosRedirectError(PaymosHttpError):
    """Raised when the upstream endpoint returns an HTTP 3xx redirect (never followed)."""

    def __init__(
        self,
        status: int,
        headers: Mapping[str, str] | None = None,
        *,
        secrets: Sequence[str] = (),
    ) -> None:
        super().__init__(
            status,
            "",
            headers=headers,
            secrets=secrets,
            message_override=f"Paymos API rejected unexpected HTTP redirect ({status}).",
        )


PaymosApiError = PaymosHttpError


@dataclass(frozen=True)
class _WireResponse:
    status: int
    body: str
    headers: Mapping[str, str]


def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


_DEFAULT_SSL_CONTEXT = _build_ssl_context()


def _parse_content_encoding(headers: httpx.Headers) -> str:
    tokens: list[str] = []
    for raw_val in headers.get_list("content-encoding"):
        for part in str(raw_val).split(","):
            tok = part.strip().lower()
            if tok:
                tokens.append(tok)
    if not tokens:
        return "identity"
    if len(tokens) > 1:
        raise PaymosError("Unsupported stacked Content-Encoding in Paymos API response.")
    enc = tokens[0]
    if enc in ("identity", "gzip", "x-gzip", "deflate"):
        return enc
    raise PaymosError(f"Unsupported Content-Encoding in Paymos API response: {enc!r}.")


class _BoundedResponseDecoder:
    """Streaming wire-byte and decompression-bomb cap (default <= 1 MiB)."""

    def __init__(
        self,
        headers: httpx.Headers,
        *,
        max_response_bytes: int,
        auto_decompress: bool,
    ) -> None:
        self._max_response_bytes = max_response_bytes
        self._buf = bytearray()
        self._raw_bytes_read = 0
        self._decompressor: Any = None
        self._deflate_fallback_allowed = False
        self._deflate_probe = bytearray()

        for raw_cl in headers.get_list("content-length"):
            stripped_cl = raw_cl.strip()
            if stripped_cl.isascii() and stripped_cl.isdigit():
                significant = stripped_cl.lstrip("0") or "0"
                if len(significant) > 18 or int(significant) > max_response_bytes:
                    raise PaymosResponseTooLargeError(
                        f"Paymos API response exceeded maximum allowed size of {max_response_bytes} bytes."
                    )

        encoding = _parse_content_encoding(headers)
        if encoding != "identity" and not auto_decompress:
            raise PaymosError(
                "Paymos API returned compressed Content-Encoding while auto_decompress=False."
            )

        if encoding in ("gzip", "x-gzip"):
            self._decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding == "deflate":
            self._decompressor = zlib.decompressobj(zlib.MAX_WBITS)
            self._deflate_fallback_allowed = True

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        self._raw_bytes_read += len(chunk)
        if self._raw_bytes_read > self._max_response_bytes:
            raise PaymosResponseTooLargeError(
                f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
            )

        if self._decompressor is None:
            if len(self._buf) + len(chunk) > self._max_response_bytes:
                raise PaymosResponseTooLargeError(
                    f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
                )
            self._buf.extend(chunk)
            return

        remaining_out = (self._max_response_bytes + 1) - len(self._buf)
        if self._deflate_fallback_allowed:
            self._deflate_probe.extend(chunk)
        try:
            out = self._decompressor.decompress(chunk, remaining_out)
        except zlib.error as exc:
            if self._deflate_fallback_allowed and len(self._buf) == 0:
                self._deflate_fallback_allowed = False
                replay_bytes = bytes(self._deflate_probe)
                self._deflate_probe.clear()
                self._decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                try:
                    out = self._decompressor.decompress(replay_bytes, remaining_out)
                except zlib.error as raw_exc:
                    raise PaymosError("Failed to decompress Paymos API response.") from raw_exc
            else:
                raise PaymosError("Failed to decompress Paymos API response.") from exc
        else:
            if self._deflate_fallback_allowed and (len(out) > 0 or self._decompressor.eof):
                self._deflate_fallback_allowed = False
                self._deflate_probe.clear()

        if len(self._buf) + len(out) > self._max_response_bytes or self._decompressor.unconsumed_tail:
            raise PaymosResponseTooLargeError(
                f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
            )
        self._buf.extend(out)

    def finish(self) -> str:
        if self._decompressor is not None:
            try:
                tail = self._decompressor.flush()
            except zlib.error as exc:
                if self._deflate_fallback_allowed and len(self._buf) == 0 and self._deflate_probe:
                    self._deflate_fallback_allowed = False
                    replay_bytes = bytes(self._deflate_probe)
                    self._deflate_probe.clear()
                    self._decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                    try:
                        out = self._decompressor.decompress(
                            replay_bytes, self._max_response_bytes + 1
                        )
                        if (
                            len(out) > self._max_response_bytes
                            or self._decompressor.unconsumed_tail
                        ):
                            raise PaymosResponseTooLargeError(
                                f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
                            )
                        self._buf.extend(out)
                        tail = self._decompressor.flush()
                    except zlib.error as raw_exc:
                        raise PaymosError(
                            "Failed to finish decompressing Paymos API response."
                        ) from raw_exc
                else:
                    raise PaymosError("Failed to finish decompressing Paymos API response.") from exc
            if (
                self._deflate_fallback_allowed
                and len(self._buf) == 0
                and len(tail) == 0
                and self._deflate_probe
                and not self._decompressor.eof
            ):
                self._deflate_fallback_allowed = False
                replay_bytes = bytes(self._deflate_probe)
                self._deflate_probe.clear()
                self._decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                try:
                    out = self._decompressor.decompress(
                        replay_bytes, self._max_response_bytes + 1
                    )
                    if (
                        len(out) > self._max_response_bytes
                        or self._decompressor.unconsumed_tail
                    ):
                        raise PaymosResponseTooLargeError(
                            f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
                        )
                    self._buf.extend(out)
                    tail = self._decompressor.flush()
                except zlib.error as raw_exc:
                    raise PaymosError(
                        "Failed to finish decompressing Paymos API response."
                    ) from raw_exc
            if len(self._buf) + len(tail) > self._max_response_bytes:
                raise PaymosResponseTooLargeError(
                    f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
                )
            self._buf.extend(tail)
            if self._raw_bytes_read > 0 and not self._decompressor.eof:
                raise PaymosError("Paymos API returned a truncated compressed response.")
            if self._decompressor.unused_data:
                raise PaymosError("Paymos API returned unexpected trailing compressed data.")

        try:
            return bytes(self._buf).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise PaymosError("Paymos API returned non-UTF-8 response bytes.") from exc


def _validate_transport_security(
    transport: Any,
    *,
    locked_base_url: str,
    owner_label: str,
) -> None:
    transport_pool = getattr(transport, "_pool", None)
    if transport_pool is None:
        return
    if "proxy" in type(transport_pool).__name__.lower():
        raise PaymosConfigurationError(
            f"{owner_label} must not configure a proxy transport."
        )
    if locked_base_url.startswith("https://"):
        ssl_ctx = getattr(transport_pool, "_ssl_context", None)
        if not isinstance(ssl_ctx, ssl.SSLContext):
            raise PaymosConfigurationError(
                f"{owner_label} must configure a strict TLS 1.2+ SSLContext for HTTPS."
            )
        if ssl_ctx.verify_mode != ssl.CERT_REQUIRED or not ssl_ctx.check_hostname:
            raise PaymosConfigurationError(
                f"{owner_label} must enable TLS certificate and hostname verification."
            )
        if hasattr(ssl, "TLSVersion") and ssl_ctx.minimum_version < ssl.TLSVersion.TLSv1_2:
            raise PaymosConfigurationError(
                f"{owner_label} must require TLS 1.2 or higher."
            )


def _validate_injected_httpx_client(
    client: Any,
    *,
    locked_base_url: str,
) -> None:
    if not isinstance(client, httpx.AsyncClient):
        raise PaymosConfigurationError("client must be an httpx.AsyncClient instance or None.")
    if client.follow_redirects:
        raise PaymosConfigurationError(
            "Injected httpx.AsyncClient must set follow_redirects=False so signed Paymos "
            "credentials never leave the locked API origin."
        )
    if bool(getattr(client, "_trust_env", False)):
        raise PaymosConfigurationError(
            "Injected httpx.AsyncClient must set trust_env=False so environment proxies or "
            "netrc cannot intercept signed Paymos requests."
        )
    if client.auth is not None:
        raise PaymosConfigurationError("Injected httpx.AsyncClient must not configure default auth.")
    client_base = str(client.base_url).rstrip("/")
    if client_base and client_base != locked_base_url:
        raise PaymosConfigurationError(
            f"Injected httpx.AsyncClient base_url must be unset or match {locked_base_url!r}."
        )
    if len(client.cookies) > 0:
        raise PaymosConfigurationError(
            "Injected httpx.AsyncClient must not carry cookies when calling Paymos API."
        )
    event_hooks = getattr(client, "event_hooks", None)
    if isinstance(event_hooks, Mapping) and any(bool(hooks) for hooks in event_hooks.values()):
        raise PaymosConfigurationError("Injected httpx.AsyncClient must not configure event_hooks.")
    client_params = getattr(client, "params", None)
    if client_params is not None and len(client_params) > 0:
        raise PaymosConfigurationError(
            "Injected httpx.AsyncClient must not configure default query params."
        )
    if getattr(client, "_mounts", None):
        raise PaymosConfigurationError(
            "Injected httpx.AsyncClient must not configure proxy or custom transport mounts."
        )
    _validate_transport_security(
        getattr(client, "_transport", None),
        locked_base_url=locked_base_url,
        owner_label="Injected httpx.AsyncClient",
    )
    for header_name in client.headers.keys():
        if isinstance(header_name, str) and header_name.lower() in _FORBIDDEN_CLIENT_HEADERS:
            raise PaymosConfigurationError(
                "Injected httpx.AsyncClient must not set default authentication, cookie, "
                "proxy, host, or framing headers."
            )


def _create_managed_async_client(
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.AsyncClient:
    kwargs: dict[str, Any] = {
        "follow_redirects": False,
        "trust_env": False,
        "http2": False,
    }
    if transport is not None:
        kwargs["transport"] = transport
    else:
        kwargs["verify"] = _DEFAULT_SSL_CONTEXT
    return httpx.AsyncClient(**kwargs)


@asynccontextmanager
async def _aclosing_if_supported(aiter: Any) -> AsyncIterator[Any]:
    """Guarantee Trio-clean async generator closure on early exit (e.g. size-cap/timeout)."""
    try:
        yield aiter
    finally:
        aclose = getattr(aiter, "aclose", None)
        if callable(aclose):
            with trio.CancelScope(shield=True):
                await aclose()


async def _execute_trio_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    *,
    overall_deadline: float,
    max_response_bytes: int,
    auto_decompress: bool,
    monotonic: Callable[[], float],
    clear_cookies: bool,
    secrets: Sequence[str] = (),
) -> _WireResponse:
    """Execute one streaming HTTP attempt inside a Trio ``fail_after`` cancellation scope."""
    if client.is_closed:
        raise PaymosError("httpx.AsyncClient is closed.")

    rem = overall_deadline - monotonic()
    if rem <= 0.0:
        raise PaymosTimeoutError("Paymos API request exceeded overall Trio deadline.")

    send_headers = dict(headers)
    send_headers["Accept-Encoding"] = "gzip, deflate" if auto_decompress else "identity"
    target_url = httpx.URL(url)
    chunk_size = min(_STREAM_CHUNK_BYTES, max_response_bytes + 1)

    try:
        with trio.fail_after(rem):
            async with client.stream(
                method,
                target_url,
                headers=send_headers,
                content=body,
                follow_redirects=False,
                timeout=httpx.Timeout(timeout=rem),
            ) as resp:
                status = resp.status_code
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}

                if 300 <= status <= 399:
                    raise PaymosRedirectError(status, headers=resp_headers, secrets=secrets)

                decoder = _BoundedResponseDecoder(
                    resp.headers,
                    max_response_bytes=max_response_bytes,
                    auto_decompress=auto_decompress,
                )

                # Iterate the innermost AsyncByteStream directly wrapped in aclosing() so
                # early termination (size-cap, decompression bomb, timeout, cancellation)
                # never leaks suspended httpx async generators under Trio strict warnings.
                raw_stream = getattr(resp.stream, "_stream", resp.stream)
                try:
                    async with _aclosing_if_supported(raw_stream.__aiter__()) as stream_iter:
                        async for raw_part in stream_iter:
                            for offset in range(0, len(raw_part), chunk_size):
                                if monotonic() >= overall_deadline:
                                    raise PaymosTimeoutError(
                                        "Paymos API request exceeded overall Trio deadline."
                                    )
                                decoder.feed(raw_part[offset : offset + chunk_size])
                except httpx.StreamConsumed as exc:
                    raise PaymosError(
                        "Paymos API response stream was already consumed."
                    ) from exc

                body_text = decoder.finish()
                return _WireResponse(status=status, body=body_text, headers=resp_headers)
    except (trio.TooSlowError, httpx.TimeoutException, TimeoutError) as exc:
        raise PaymosTimeoutError("Paymos API request timed out.") from exc
    finally:
        if clear_cookies:
            client.cookies.clear()


# ---------------------------------------------------------------------------
# Strict payload builders & response validators
# ---------------------------------------------------------------------------


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or "\x00" in value
        or contains_control_char(value)
        or contains_lone_surrogate(value)
    ):
        raise PaymosValidationError(f"Parameter '{field_name}' must be a non-empty valid string.")
    return value.strip()


def _optional_str_filter(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    return _require_non_empty_str(value, field_name)


def _format_onchain_crypto_amount(
    amount: Decimal | str | int,
    *,
    label: str = "Withdrawal amount",
) -> str:
    if isinstance(amount, bool):
        raise PaymosValidationError(f"{label} must be a Decimal, str, or int (not bool).")
    if isinstance(amount, float):
        raise PaymosValidationError(
            f"{label} must never be a binary float; pass a Decimal, str, or int."
        )
    if isinstance(amount, str):
        if not is_valid_decimal_amount(amount):
            raise PaymosValidationError(
                f"{label} must be a strictly positive decimal string (up to 18 decimals)."
            )
        return amount
    if isinstance(amount, Decimal):
        if not amount.is_finite():
            raise PaymosValidationError(f"{label} must be a finite decimal number.")
        tup = amount.as_tuple()
        exp = tup.exponent
        if (
            not isinstance(exp, int)
            or exp < -18
            or exp > 20
            or len(tup.digits) > 38
            or amount.adjusted() > 20
        ):
            raise PaymosValidationError(
                f"{label} exceeds supported decimal precision or magnitude bounds."
            )
        if amount <= 0:
            raise PaymosValidationError(f"{label} must be strictly greater than zero.")
        try:
            with localcontext() as ctx:
                ctx.prec = 50
                formatted = f"{amount:f}"
        except (InvalidOperation, Overflow) as exc:
            raise PaymosValidationError(
                f"{label} could not be formatted within decimal bounds."
            ) from exc
        if not is_valid_decimal_amount(formatted):
            raise PaymosValidationError(
                f"{label} must be a positive decimal with at most 18 decimal places."
            )
        return formatted
    if isinstance(amount, int):
        if amount <= 0 or amount >= 10**20:
            raise PaymosValidationError(
                f"{label} must be a positive integer within supported magnitude bounds."
            )
        return str(amount)
    raise PaymosValidationError(f"{label} must be a Decimal, str, or int.")


def _format_withdrawal_amount(amount: Decimal | str | int) -> str:
    return _format_onchain_crypto_amount(amount, label="Withdrawal amount")


def _normalize_invoice_product(item: Any) -> dict[str, Any]:
    if not isinstance(item, Mapping):
        raise PaymosValidationError("Each invoice product item must be a mapping.")
    extra_keys = set(item.keys()) - _PRODUCT_ALLOWED_FIELDS
    if extra_keys:
        raise PaymosValidationError(
            f"Unexpected invoice product field(s): {', '.join(sorted(str(k) for k in extra_keys))}."
        )

    raw_title = item.get("title")
    if (
        not isinstance(raw_title, str)
        or "\x00" in raw_title
        or contains_lone_surrogate(raw_title)
        or not raw_title.strip()
    ):
        raise PaymosValidationError("products[].title must be a non-empty UTF-8 string.")
    clean_title = raw_title.strip()
    if len(clean_title) > _MAX_PRODUCT_TITLE_SCALARS:
        raise PaymosValidationError(
            f"products[].title must be at most {_MAX_PRODUCT_TITLE_SCALARS} characters."
        )

    quantity = item.get("quantity")
    if isinstance(quantity, bool) or not isinstance(quantity, int) or not (1 <= quantity <= _MAX_INT32):
        raise PaymosValidationError(
            f"products[].quantity must be an integer between 1 and {_MAX_INT32}."
        )

    unit_amount = item.get("unit_amount")
    if not is_valid_non_negative_decimal_amount(unit_amount):
        raise PaymosValidationError(
            "products[].unit_amount must be a non-negative decimal string without whitespace."
        )

    serialized: dict[str, Any] = {
        "title": clean_title,
        "quantity": quantity,
        "unit_amount": unit_amount,
    }

    description = item.get("description")
    if description is not None:
        if (
            not isinstance(description, str)
            or "\x00" in description
            or contains_lone_surrogate(description)
        ):
            raise PaymosValidationError("products[].description must be a valid UTF-8 string.")
        clean_desc = description.strip()
        if clean_desc:
            if len(clean_desc) > _MAX_PRODUCT_DESCRIPTION_SCALARS:
                raise PaymosValidationError(
                    f"products[].description must be at most {_MAX_PRODUCT_DESCRIPTION_SCALARS} characters."
                )
            serialized["description"] = clean_desc

    return serialized


def build_invoice_payload(
    *,
    project_id: str,
    amount: Decimal | str | int,
    currency: str,
    external_order_id: str,
    network: str | None = None,
    customer_fee_percent: int | None = None,
    client_id: str | None = None,
    products: Sequence[Mapping[str, Any]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Validate and assemble a strict 8-field allowlisted ``POST /v1/invoices`` payload."""
    if extra:
        bad = ", ".join(sorted(str(k) for k in extra.keys()))
        raise PaymosValidationError(
            f"POST /v1/invoices enforces a strict 8-field allowlist (unexpected: {bad})."
        )
    try:
        clean_project = validate_project_id(project_id)
    except ValueError as exc:
        raise PaymosValidationError(str(exc)) from exc

    clean_currency = _require_non_empty_str(currency, "currency").upper()
    if not is_supported_currency(clean_currency):
        raise PaymosValidationError(
            "currency must be one of Paymos's 45 ISO 4217 fiats, "
            "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
        )
    try:
        formatted_amount = format_amount_for_currency(amount, clean_currency)
    except ValueError as exc:
        raise PaymosValidationError(str(exc)) from exc

    if (
        not isinstance(external_order_id, str)
        or "\x00" in external_order_id
        or contains_control_char(external_order_id)
        or contains_lone_surrogate(external_order_id)
        or not external_order_id.strip()
        or utf16_len(external_order_id.strip()) > 128
    ):
        raise PaymosValidationError(
            "external_order_id must be 1..128 UTF-16 code units without control characters."
        )
    clean_order_id = external_order_id.strip()
    if clean_order_id.lower().startswith("wgt_"):
        raise PaymosValidationError(
            "external_order_id must not start with the reserved 'wgt_' prefix."
        )

    body: dict[str, Any] = {
        "project_id": clean_project,
        "amount": formatted_amount,
        "currency": clean_currency,
        "external_order_id": clean_order_id,
    }

    if network is not None and network != "":
        clean_network = _require_non_empty_str(network, "network").upper()
        if not is_crypto_currency(clean_currency):
            raise PaymosValidationError(
                "network must be omitted for fiat-priced invoices; it is only valid for crypto currencies."
            )
        if not is_deposit_network(clean_network):
            raise PaymosValidationError(
                "network must be one of the 13 supported Paymos deposit networks."
            )
        body["network"] = clean_network

    if customer_fee_percent is not None:
        if (
            isinstance(customer_fee_percent, bool)
            or not isinstance(customer_fee_percent, int)
            or not (0 <= customer_fee_percent <= 100)
        ):
            raise PaymosValidationError(
                "customer_fee_percent must be an integer between 0 and 100."
            )
        body["customer_fee_percent"] = customer_fee_percent

    if client_id is not None and client_id != "":
        if (
            not isinstance(client_id, str)
            or "\x00" in client_id
            or contains_control_char(client_id)
            or contains_lone_surrogate(client_id)
        ):
            raise PaymosValidationError("client_id must be a valid UTF-8 string without controls.")
        clean_client_id = client_id.strip()
        if clean_client_id:
            if utf16_len(clean_client_id) > _MAX_CLIENT_ID_UTF16:
                raise PaymosValidationError(
                    f"client_id must be at most {_MAX_CLIENT_ID_UTF16} UTF-16 code units."
                )
            body["client_id"] = clean_client_id

    if products is not None:
        if isinstance(products, (str, bytes, bytearray)) or not isinstance(products, Sequence):
            raise PaymosValidationError("products must be a sequence of product mappings.")
        if not (1 <= len(products) <= 50):
            raise PaymosValidationError("products must contain between 1 and 50 items.")
        body["products"] = [_normalize_invoice_product(item) for item in products]

    if not set(body.keys()).issubset(INVOICE_CREATE_ALLOWED_FIELDS):
        raise PaymosValidationError("Invoice payload exceeded strict 8-field allowlist.")
    return body


def build_payment_channel_payload(
    *,
    project_id: str,
    external_id: str,
    **extra: Any,
) -> dict[str, str]:
    """Build strict ``POST /v1/payment-channels`` payload (ONLY ``project_id`` + ``external_id``).

    Rejects deposit-only networks (``NEAR``/``SUI``) and any unexpected extra fields.
    """
    if extra:
        if "network" in extra:
            raw_net = extra["network"]
            if isinstance(raw_net, str) and raw_net.strip().upper() in _DEPOSIT_ONLY_SET:
                raise PaymosValidationError(
                    f"Network {raw_net.strip().upper()} is deposit-only and not supported for Payment Channels."
                )
        bad = ", ".join(sorted(str(k) for k in extra.keys()))
        raise PaymosValidationError(
            f"POST /v1/payment-channels accepts ONLY project_id and external_id (unexpected: {bad})."
        )
    try:
        clean_project = validate_project_id(project_id)
    except ValueError as exc:
        raise PaymosValidationError(str(exc)) from exc
    clean_external = _require_non_empty_str(external_id, "external_id")
    if utf16_len(clean_external) > 128:
        raise PaymosValidationError("external_id must be 1..128 UTF-16 code units.")
    body = {
        "project_id": clean_project,
        "external_id": clean_external,
    }
    if set(body.keys()) != PAYMENT_CHANNEL_CREATE_ALLOWED_FIELDS:
        raise PaymosValidationError("Payment channel payload failed strict 2-field allowlist.")
    return body


def build_withdrawal_payload(
    *,
    destination_address: str,
    network: str,
    currency: str,
    amount: Decimal | str | int,
    external_order_id: str,
    **extra: Any,
) -> dict[str, str]:
    """Build strict 5-field ``POST /v1/withdrawals`` payload (NO ``memo``; rejects ``NEAR``/``SUI``)."""
    if extra:
        bad = ", ".join(sorted(str(k) for k in extra.keys()))
        raise PaymosValidationError(
            f"POST /v1/withdrawals enforces a strict 5-field allowlist (unexpected: {bad})."
        )
    clean_dest = _require_non_empty_str(destination_address, "destination_address")
    if contains_anchored_secret_prefix(clean_dest):
        raise PaymosValidationError("destination_address must not contain Paymos credentials.")

    try:
        clean_network = validate_withdrawal_network(network)
    except ValueError as exc:
        raise PaymosValidationError(str(exc)) from exc

    clean_currency = _require_non_empty_str(currency, "currency").upper()
    if not is_crypto_currency(clean_currency):
        raise PaymosValidationError(
            "Withdrawal currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) "
            "or gold-backed XAUT."
        )

    formatted_amount = _format_withdrawal_amount(amount)

    clean_order_id = _require_non_empty_str(external_order_id, "external_order_id")
    if utf16_len(clean_order_id) > _MAX_WITHDRAWAL_ORDER_ID_UTF16:
        raise PaymosValidationError(
            f"external_order_id must be 1..{_MAX_WITHDRAWAL_ORDER_ID_UTF16} UTF-16 code units."
        )

    body = {
        "destination_address": clean_dest,
        "network": clean_network,
        "currency": clean_currency,
        "amount": formatted_amount,
        "external_order_id": clean_order_id,
    }
    if set(body.keys()) != WITHDRAWAL_CREATE_ALLOWED_FIELDS:
        raise PaymosValidationError("Withdrawal payload failed strict 5-field allowlist.")
    return body


def build_refund_payload(
    *,
    invoice_id: str,
    external_order_id: str,
    mode: str = "full",
    **extra: Any,
) -> dict[str, str]:
    """Build strict ``POST /v1/refunds`` payload (server-calculated; rejects amount/address/network)."""
    try:
        return _build_refund_payload_core(
            invoice_id=invoice_id,
            external_order_id=external_order_id,
            mode=mode,
            **extra,
        )
    except ValueError as exc:
        raise PaymosValidationError(str(exc)) from exc


def validate_balances_response(data: Any) -> list[dict[str, str]]:
    """Strictly validate ``GET /v1/balances`` top-level JSON array ``[{currency, available}]``."""
    if not isinstance(data, list):
        raise PaymosError(
            "Paymos GET /v1/balances response must be a top-level JSON array of {currency, available} objects."
        )
    validated: list[dict[str, str]] = []
    for item in data:
        if not isinstance(item, dict):
            raise PaymosError("Each entry in GET /v1/balances must be a JSON object.")
        raw_currency = item.get("currency")
        raw_available = item.get("available")
        if (
            not isinstance(raw_currency, str)
            or not _CURRENCY_CODE_RE.fullmatch(raw_currency)
            or contains_anchored_secret_prefix(raw_currency)
        ):
            raise PaymosError("Malformed balance item: currency must be an uppercase ASCII asset code.")
        if isinstance(raw_available, (float, int, bool)) or not is_valid_non_negative_decimal_amount(
            raw_available
        ):
            raise PaymosError(
                "Malformed balance item: available must be a non-negative decimal string (never a raw float)."
            )
        validated.append({"currency": raw_currency, "available": raw_available})
    return validated


def _validate_server_time_payload(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise PaymosError("Paymos /v1/time response must be a JSON object.")
    server_time = data.get("server_time")
    if (
        isinstance(server_time, bool)
        or not isinstance(server_time, int)
        or not (MIN_SERVER_TIME_SECONDS <= server_time <= MAX_SERVER_TIME_SECONDS)
    ):
        raise PaymosError("Paymos /v1/time returned an invalid or out-of-bounds server_time.")
    return data


def _validate_cancel_reason(reason: Any) -> str:
    if (
        not isinstance(reason, str)
        or "\x00" in reason
        or contains_lone_surrogate(reason)
        or not reason.strip()
        or utf16_len(reason.strip()) > _MAX_CANCEL_REASON_UTF16
    ):
        raise PaymosValidationError(
            f"reason is required and must be 1..{_MAX_CANCEL_REASON_UTF16} UTF-16 code units."
        )
    return reason.strip()


def _validate_invoice_response(
    result: Any,
    *,
    expected_is_test: bool,
    expected_invoice_id: str | None = None,
    require_checkout_url: bool = False,
    endpoint_label: str = "Paymos invoice endpoint",
) -> dict[str, Any]:
    """Validate invoice wire response: ``inv_*`` ID, ``is_test`` match, checkout URL binding, and late-payment invariant."""
    if not isinstance(result, dict):
        raise PaymosError(f"{endpoint_label} response must be a JSON object.")

    raw_id = result.get("invoice_id")
    if not isinstance(raw_id, str):
        raise PaymosError(f"{endpoint_label} response is missing invoice_id.")
    try:
        clean_id = validate_prefixed_invoice_id(raw_id)
    except ValueError as exc:
        raise PaymosError(f"{endpoint_label} returned an invalid invoice_id.") from exc

    if expected_invoice_id is not None and clean_id != expected_invoice_id:
        raise PaymosError(
            f"{endpoint_label} returned invoice_id {clean_id!r} which does not match requested {expected_invoice_id!r}."
        )

    is_test_val = result.get("is_test")
    if not isinstance(is_test_val, bool):
        raise PaymosError(f"{endpoint_label} response is missing boolean is_test.")
    if is_test_val != expected_is_test:
        raise PaymosError(
            f"{endpoint_label} returned is_test={is_test_val!r}, contradicting client is_sandbox={expected_is_test!r}."
        )

    raw_status = result.get("status")
    if raw_status is not None and not is_invoice_status(raw_status):
        raise PaymosError(f"{endpoint_label} returned an unknown invoice status.")

    paid_late_at = result.get("paid_late_at")
    if paid_late_at is not None:
        if (
            isinstance(paid_late_at, bool)
            or not isinstance(paid_late_at, int)
            or not (1 <= paid_late_at <= MAX_UNIX_TIMESTAMP)
        ):
            raise PaymosError(f"{endpoint_label} returned an invalid paid_late_at timestamp.")
        if raw_status not in LATE_PAYMENT_ALLOWED_STATUSES:
            raise PaymosError(
                f"{endpoint_label} returned paid_late_at with non-late status {raw_status!r} "
                "(must stay 'expired' or 'underpaid', never 'paid')."
            )

    found_checkout_url = False
    for url_key in ("hosted_checkout_url", "payment_url"):
        raw_url = result.get(url_key)
        if raw_url is not None:
            found_checkout_url = True
            if not isinstance(raw_url, str):
                raise PaymosError(f"{endpoint_label} returned a non-string {url_key}.")
            try:
                validate_hosted_checkout_url(raw_url, expected_invoice_id=clean_id)
            except ValueError as exc:
                raise PaymosError(
                    f"{endpoint_label} returned {url_key} outside the Hosted Checkout allowlist "
                    "or not bound to the returned invoice_id."
                ) from exc

    if require_checkout_url and not found_checkout_url:
        raise PaymosError(
            f"{endpoint_label} response is missing hosted_checkout_url / payment_url."
        )

    return result


def _validate_payment_channel_numeric_fields(
    obj: Any,
    *,
    endpoint_label: str,
) -> None:
    """Reject raw IEEE-754 floats everywhere EXCEPT finite 0..100 fee percentage fields."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _PAYMENT_CHANNEL_ALLOWED_FLOAT_KEYS:
                if v is not None:
                    if (
                        isinstance(v, bool)
                        or not isinstance(v, (int, float))
                        or not math.isfinite(float(v))
                        or not (0.0 <= float(v) <= 100.0)
                    ):
                        raise PaymosError(
                            f"{endpoint_label} returned invalid {k} "
                            "(must be a finite percentage in 0..100 or null)."
                        )
            elif isinstance(v, float):
                raise PaymosError(
                    f"{endpoint_label} returned disallowed binary float for field {k!r}."
                )
            elif isinstance(v, (dict, list)):
                _validate_payment_channel_numeric_fields(v, endpoint_label=endpoint_label)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, float):
                raise PaymosError(f"{endpoint_label} returned disallowed binary float in array.")
            if isinstance(item, (dict, list)):
                _validate_payment_channel_numeric_fields(item, endpoint_label=endpoint_label)


def _validate_payment_channel_response(
    result: Any,
    *,
    expected_is_test: bool,
    expected_channel_id: str | None = None,
    endpoint_label: str = "Paymos payment channel endpoint",
) -> dict[str, Any]:
    """Validate Payment Channel wire object (``is_test`` match, fee %, 11 networks, 5 crypto symbols)."""
    if not isinstance(result, dict):
        raise PaymosError(f"{endpoint_label} response must be a JSON object.")

    _validate_payment_channel_numeric_fields(result, endpoint_label=endpoint_label)

    raw_id = result.get("id")
    if raw_id is not None:
        if not isinstance(raw_id, str):
            raise PaymosError(f"{endpoint_label} returned non-string channel id.")
        try:
            clean_id = validate_payment_channel_id(raw_id)
        except ValueError as exc:
            raise PaymosError(f"{endpoint_label} returned an invalid payment channel id.") from exc
        if expected_channel_id is not None and clean_id != expected_channel_id:
            raise PaymosError(
                f"{endpoint_label} returned id {clean_id!r}, contradicting requested {expected_channel_id!r}."
            )

    is_test_val = result.get("is_test")
    if not isinstance(is_test_val, bool):
        raise PaymosError(f"{endpoint_label} response is missing boolean is_test.")
    if is_test_val != expected_is_test:
        raise PaymosError(
            f"{endpoint_label} returned is_test={is_test_val!r}, contradicting client is_sandbox={expected_is_test!r}."
        )

    networks = result.get("networks")
    if networks is not None:
        if not isinstance(networks, list):
            raise PaymosError(f"{endpoint_label} returned non-list networks field.")
        for entry in networks:
            if not isinstance(entry, dict):
                raise PaymosError(f"{endpoint_label} returned malformed network entry.")
            net = entry.get("network")
            if not isinstance(net, str) or not is_payment_channel_network(net.upper()):
                raise PaymosError(
                    f"{endpoint_label} returned unsupported Payment Channel network {net!r} "
                    "(NEAR and SUI are deposit-only)."
                )
            tokens = entry.get("tokens")
            if tokens is not None:
                if not isinstance(tokens, list):
                    raise PaymosError(f"{endpoint_label} returned non-list network tokens field.")
                for tok in tokens:
                    if not isinstance(tok, dict):
                        raise PaymosError(f"{endpoint_label} returned malformed asset entry.")
                    sym = tok.get("symbol")
                    if not isinstance(sym, str) or not is_crypto_currency(sym.upper()):
                        raise PaymosError(
                            f"{endpoint_label} returned unsupported Payment Channel asset symbol {sym!r}."
                        )
                    min_dep = tok.get("minimum_deposit")
                    if min_dep is not None and (
                        isinstance(min_dep, (float, int, bool))
                        or not is_valid_non_negative_decimal_amount(min_dep)
                    ):
                        raise PaymosError(
                            f"{endpoint_label} returned invalid minimum_deposit (must be a decimal string or null)."
                        )
    return result


def _validate_payment_channel_deposit_response(
    result: Any,
    *,
    expected_is_test: bool,
    expected_deposit_id: str | None = None,
    endpoint_label: str = "Paymos payment channel deposit endpoint",
) -> dict[str, Any]:
    """Validate Payment Channel Deposit wire object (``is_test`` match, fee %, amounts, 11 networks)."""
    if not isinstance(result, dict):
        raise PaymosError(f"{endpoint_label} response must be a JSON object.")

    _validate_payment_channel_numeric_fields(result, endpoint_label=endpoint_label)

    for amt_field in _DEPOSIT_DECIMAL_AMOUNT_FIELDS:
        if amt_field in result and result[amt_field] is not None:
            raw_amt = result[amt_field]
            if isinstance(raw_amt, (float, int, bool)) or not is_valid_non_negative_decimal_amount(
                raw_amt
            ):
                raise PaymosError(
                    f"{endpoint_label} returned invalid {amt_field} "
                    "(must be a non-negative decimal string or null)."
                )

    raw_id = result.get("id")
    if raw_id is not None:
        if not isinstance(raw_id, str):
            raise PaymosError(f"{endpoint_label} returned non-string deposit id.")
        try:
            clean_id = validate_payment_channel_deposit_id(raw_id)
        except ValueError as exc:
            raise PaymosError(
                f"{endpoint_label} returned an invalid payment channel deposit id."
            ) from exc
        if expected_deposit_id is not None and clean_id != expected_deposit_id:
            raise PaymosError(
                f"{endpoint_label} returned id {clean_id!r}, contradicting requested {expected_deposit_id!r}."
            )

    is_test_val = result.get("is_test")
    if not isinstance(is_test_val, bool):
        raise PaymosError(f"{endpoint_label} response is missing boolean is_test.")
    if is_test_val != expected_is_test:
        raise PaymosError(
            f"{endpoint_label} returned is_test={is_test_val!r}, contradicting client is_sandbox={expected_is_test!r}."
        )

    net = result.get("network")
    if net is not None:
        if not isinstance(net, str) or not is_payment_channel_network(net.upper()):
            raise PaymosError(
                f"{endpoint_label} returned unsupported Payment Channel network {net!r} "
                "(NEAR and SUI are deposit-only)."
            )

    cur = result.get("currency")
    if cur is not None:
        if not isinstance(cur, str) or not is_crypto_currency(cur.upper()):
            raise PaymosError(f"{endpoint_label} returned unsupported crypto currency {cur!r}.")

    return result


def _validate_refund_response(
    result: Any,
    *,
    expected_is_test: bool,
    expected_refund_id: str | None = None,
    endpoint_label: str = "Paymos refund endpoint",
) -> dict[str, Any]:
    """Validate Refund wire object (``is_test`` match, IDs, and 11 withdrawal networks)."""
    if not isinstance(result, dict):
        raise PaymosError(f"{endpoint_label} response must be a JSON object.")

    raw_wdr_id = result.get("withdrawal_id")
    if raw_wdr_id is not None:
        if not isinstance(raw_wdr_id, str):
            raise PaymosError(f"{endpoint_label} returned non-string withdrawal_id.")
        try:
            clean_wdr = validate_withdrawal_id(raw_wdr_id)
        except ValueError as exc:
            raise PaymosError(f"{endpoint_label} returned an invalid withdrawal_id.") from exc
        if expected_refund_id is not None and clean_wdr != expected_refund_id:
            raise PaymosError(
                f"{endpoint_label} returned withdrawal_id {clean_wdr!r}, contradicting requested {expected_refund_id!r}."
            )

    raw_inv_id = result.get("invoice_id")
    if raw_inv_id is not None:
        if not isinstance(raw_inv_id, str):
            raise PaymosError(f"{endpoint_label} returned non-string invoice_id.")
        try:
            validate_prefixed_invoice_id(raw_inv_id)
        except ValueError as exc:
            raise PaymosError(f"{endpoint_label} returned an invalid invoice_id.") from exc

    is_test_val = result.get("is_test")
    if not isinstance(is_test_val, bool):
        raise PaymosError(f"{endpoint_label} response is missing boolean is_test.")
    if is_test_val != expected_is_test:
        raise PaymosError(
            f"{endpoint_label} returned is_test={is_test_val!r}, contradicting client is_sandbox={expected_is_test!r}."
        )

    net = result.get("network")
    if net is not None:
        if not isinstance(net, str) or not is_withdrawal_network(net.upper()):
            raise PaymosError(
                f"{endpoint_label} returned unsupported refund network {net!r} "
                "(NEAR and SUI are deposit-only)."
            )

    return result


def _validate_withdrawal_response(
    result: Any,
    *,
    expected_is_test: bool,
    expected_withdrawal_id: str | None = None,
    endpoint_label: str = "Paymos withdrawal endpoint",
) -> dict[str, Any]:
    """Validate Withdrawal wire object (``is_test`` match, ``wdr_*``, and 11 withdrawal networks)."""
    if not isinstance(result, dict):
        raise PaymosError(f"{endpoint_label} response must be a JSON object.")

    raw_id = result.get("withdrawal_id")
    if raw_id is not None:
        if not isinstance(raw_id, str):
            raise PaymosError(f"{endpoint_label} returned non-string withdrawal_id.")
        try:
            clean_id = validate_withdrawal_id(raw_id)
        except ValueError as exc:
            raise PaymosError(f"{endpoint_label} returned an invalid withdrawal_id.") from exc
        if expected_withdrawal_id is not None and clean_id != expected_withdrawal_id:
            raise PaymosError(
                f"{endpoint_label} returned withdrawal_id {clean_id!r}, contradicting requested {expected_withdrawal_id!r}."
            )

    is_test_val = result.get("is_test")
    if not isinstance(is_test_val, bool):
        raise PaymosError(f"{endpoint_label} response is missing boolean is_test.")
    if is_test_val != expected_is_test:
        raise PaymosError(
            f"{endpoint_label} returned is_test={is_test_val!r}, contradicting client is_sandbox={expected_is_test!r}."
        )

    net = result.get("network")
    if net is not None:
        if not isinstance(net, str) or not is_withdrawal_network(net.upper()):
            raise PaymosError(
                f"{endpoint_label} returned unsupported withdrawal network {net!r} "
                "(NEAR and SUI are deposit-only)."
            )

    return result


def _parse_rfc3339_timestamp(value: str, field_name: str) -> datetime:
    m = _RFC3339_RE.fullmatch(value)
    if m is None:
        raise PaymosValidationError(
            f"{field_name} must be a valid RFC 3339 timestamp with timezone (e.g. '2026-01-01T00:00:00Z')."
        )
    year = int(m.group(1))
    month = int(m.group(2))
    day = int(m.group(3))
    hour = int(m.group(4))
    minute = int(m.group(5))
    second = int(m.group(6))
    frac = m.group(7)
    microsecond = int(frac.ljust(6, "0")[:6]) if frac else 0
    if m.group(8) is not None:
        tz = timezone.utc
    else:
        sign = 1 if m.group(9) == "+" else -1
        tz_h = int(m.group(10))
        tz_m = int(m.group(11))
        if tz_h > 23 or tz_m > 59:
            raise PaymosValidationError(f"{field_name} contains an out-of-range RFC 3339 timezone offset.")
        tz = timezone(timedelta(hours=sign * tz_h, minutes=sign * tz_m))
    try:
        return datetime(year, month, day, hour, minute, second, microsecond, tzinfo=tz)
    except ValueError as exc:
        raise PaymosValidationError(f"{field_name} is not a valid calendar RFC 3339 timestamp.") from exc


def _is_idempotent_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS"}


def _is_retryable_429_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS", "POST"}


def _validate_max_pages(max_pages: int) -> int:
    if (
        isinstance(max_pages, bool)
        or not isinstance(max_pages, int)
        or not (1 <= max_pages <= MAX_ALLOWED_PAGES)
    ):
        raise PaymosValidationError(
            f"max_pages must be an integer between 1 and {MAX_ALLOWED_PAGES}."
        )
    return max_pages


def _validate_status_filter(
    status: str | Sequence[str],
    allowed: frozenset[str],
    label: str,
) -> str | list[str]:
    """Validate a single status string or deduplicated non-empty status sequence."""
    if isinstance(status, str):
        cs = _require_non_empty_str(status, "status")
        if cs not in allowed:
            raise PaymosValidationError(f"Invalid {label} status filter: {cs!r}.")
        return cs
    if isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
        if not status:
            raise PaymosValidationError("status sequence cannot be empty.")
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in status:
            cs = _require_non_empty_str(item, "status")
            if cs not in allowed:
                raise PaymosValidationError(f"Invalid {label} status filter: {cs!r}.")
            if cs in seen:
                raise PaymosValidationError(f"Duplicate {label} status filter: {cs!r}.")
            seen.add(cs)
            cleaned.append(cs)
        return cleaned
    raise PaymosValidationError("status must be a string or sequence of strings.")


def _build_invoice_list_filters(
    *,
    project_id: str | None = None,
    limit: int | None = None,
    cursor: str | None = None,
    status: str | Sequence[str] | None = None,
    external_order_id: str | None = None,
    created_from: int | None = None,
    created_to: int | None = None,
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if project_id is not None:
        try:
            filters["project_id"] = validate_project_id(project_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
            raise PaymosValidationError("limit must be an integer between 1 and 100.")
        filters["limit"] = limit
    clean_cursor = _optional_str_filter(cursor, "cursor")
    if clean_cursor is not None:
        filters["cursor"] = clean_cursor
    if status is not None:
        filters["status"] = _validate_status_filter(status, _INVOICE_STATUS_SET, "invoice")
    clean_order = _optional_str_filter(external_order_id, "external_order_id")
    if clean_order is not None:
        filters["external_order_id"] = clean_order
    if created_from is not None:
        if (
            isinstance(created_from, bool)
            or not isinstance(created_from, int)
            or not (0 <= created_from <= _MAX_LIST_UNIX_TIMESTAMP)
        ):
            raise PaymosValidationError(
                f"created_from must be an integer Unix timestamp between 0 and {_MAX_LIST_UNIX_TIMESTAMP}."
            )
        filters["created_from"] = created_from
    if created_to is not None:
        if (
            isinstance(created_to, bool)
            or not isinstance(created_to, int)
            or not (0 <= created_to <= _MAX_LIST_UNIX_TIMESTAMP)
        ):
            raise PaymosValidationError(
                f"created_to must be an integer Unix timestamp between 0 and {_MAX_LIST_UNIX_TIMESTAMP}."
            )
        filters["created_to"] = created_to
    if created_from is not None and created_to is not None and created_from >= created_to:
        raise PaymosValidationError("created_from must be strictly less than created_to.")
    return filters


def _build_payment_channel_list_filters(
    *,
    project_id: str | None = None,
    status: str | Sequence[str] | None = None,
    external_id: str | None = None,
    cursor: str | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if project_id is not None:
        try:
            filters["project_id"] = validate_project_id(project_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
    if status is not None:
        filters["status"] = _validate_status_filter(
            status, _PAYMENT_CHANNEL_STATUS_SET, "payment channel"
        )
    clean_ext = _optional_str_filter(external_id, "external_id")
    if clean_ext is not None:
        filters["external_id"] = clean_ext
    clean_cursor = _optional_str_filter(cursor, "cursor")
    if clean_cursor is not None:
        filters["cursor"] = clean_cursor
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
            raise PaymosValidationError("limit must be an integer between 1 and 100.")
        filters["limit"] = limit
    return filters


def _build_refund_list_filters(
    *,
    invoice_id: str | None = None,
    status: str | Sequence[str] | None = None,
    created_from: str | None = None,
    created_to: str | None = None,
    cursor: str | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if invoice_id is not None:
        try:
            filters["invoice_id"] = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
    if status is not None:
        filters["status"] = _validate_status_filter(status, _WITHDRAWAL_STATUS_SET, "refund")
    clean_from = _optional_str_filter(created_from, "created_from")
    from_dt: datetime | None = None
    if clean_from is not None:
        from_dt = _parse_rfc3339_timestamp(clean_from, "created_from")
        filters["created_from"] = clean_from
    clean_to = _optional_str_filter(created_to, "created_to")
    to_dt: datetime | None = None
    if clean_to is not None:
        to_dt = _parse_rfc3339_timestamp(clean_to, "created_to")
        filters["created_to"] = clean_to
    if from_dt is not None and to_dt is not None and from_dt >= to_dt:
        raise PaymosValidationError("created_from must be strictly earlier than created_to.")
    clean_cursor = _optional_str_filter(cursor, "cursor")
    if clean_cursor is not None:
        filters["cursor"] = clean_cursor
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
            raise PaymosValidationError("limit must be an integer between 1 and 100.")
        filters["limit"] = limit
    return filters


def _build_payment_channel_deposit_list_filters(
    *,
    project_id: str | None = None,
    payment_channel_id: str | None = None,
    confirmed_from: int | None = None,
    cursor: str | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if project_id is not None:
        try:
            filters["project_id"] = validate_project_id(project_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
    if payment_channel_id is not None:
        try:
            filters["payment_channel_id"] = validate_payment_channel_id(payment_channel_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
    if confirmed_from is not None:
        if (
            isinstance(confirmed_from, bool)
            or not isinstance(confirmed_from, int)
            or not (0 <= confirmed_from <= _MAX_LIST_UNIX_TIMESTAMP)
        ):
            raise PaymosValidationError(
                f"confirmed_from must be an integer Unix timestamp between 0 and {_MAX_LIST_UNIX_TIMESTAMP}."
            )
        filters["confirmed_from"] = confirmed_from
    clean_cursor = _optional_str_filter(cursor, "cursor")
    if clean_cursor is not None:
        filters["cursor"] = clean_cursor
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
            raise PaymosValidationError("limit must be an integer between 1 and 100.")
        filters["limit"] = limit
    return filters


def _build_withdrawal_list_filters(
    *,
    limit: int | None = None,
    cursor: str | None = None,
    status: str | Sequence[str] | None = None,
    external_order_id: str | None = None,
    created_from: int | None = None,
    created_to: int | None = None,
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
            raise PaymosValidationError("limit must be an integer between 1 and 100.")
        filters["limit"] = limit
    clean_cursor = _optional_str_filter(cursor, "cursor")
    if clean_cursor is not None:
        filters["cursor"] = clean_cursor
    if status is not None:
        filters["status"] = _validate_status_filter(status, _WITHDRAWAL_STATUS_SET, "withdrawal")
    clean_order = _optional_str_filter(external_order_id, "external_order_id")
    if clean_order is not None:
        filters["external_order_id"] = clean_order
    if created_from is not None:
        if (
            isinstance(created_from, bool)
            or not isinstance(created_from, int)
            or not (0 <= created_from <= _MAX_LIST_UNIX_TIMESTAMP)
        ):
            raise PaymosValidationError(
                f"created_from must be an integer Unix timestamp between 0 and {_MAX_LIST_UNIX_TIMESTAMP}."
            )
        filters["created_from"] = created_from
    if created_to is not None:
        if (
            isinstance(created_to, bool)
            or not isinstance(created_to, int)
            or not (0 <= created_to <= _MAX_LIST_UNIX_TIMESTAMP)
        ):
            raise PaymosValidationError(
                f"created_to must be an integer Unix timestamp between 0 and {_MAX_LIST_UNIX_TIMESTAMP}."
            )
        filters["created_to"] = created_to
    if created_from is not None and created_to is not None and created_from >= created_to:
        raise PaymosValidationError("created_from must be strictly less than created_to.")
    return filters


class PaymosTrioClient:
    """Idiomatic Trio structured-concurrency async client for the Paymos Merchant API v1.

    Usage::

        async with PaymosTrioClient(api_key, api_secret) as client:
            invoice = await client.create_invoice(
                project_id="prj_demo1",
                amount="25.00",
                currency="USDT",
                external_order_id="order-1001",
            )
    """

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        project_id: str | None = None,
        base_url: str = API_BASE_URL,
        allow_loopback_http: bool = False,
        client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        auto_decompress: bool = True,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        clock: Callable[[], float] | None = None,
        monotonic: Callable[[], float] | None = None,
    ) -> None:
        try:
            self.key_metadata = validate_credential_pair(api_key, api_secret)
            self.base_url = validate_api_base_url(
                base_url,
                allow_loopback_http=allow_loopback_http,
            )
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=(api_secret,)) from exc

        if not isinstance(auto_decompress, bool):
            raise PaymosConfigurationError("auto_decompress must be a bool.")

        if project_id is None:
            self.project_id: str | None = None
        else:
            try:
                self.project_id = validate_project_id(project_id)
            except ValueError as exc:
                raise PaymosValidationError(str(exc)) from exc

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise PaymosConfigurationError("timeout_seconds must be a positive finite number.")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or not (64 <= max_response_bytes <= DEFAULT_MAX_RESPONSE_BYTES)
        ):
            raise PaymosConfigurationError(
                f"max_response_bytes must be an integer between 64 and {DEFAULT_MAX_RESPONSE_BYTES}."
            )
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")
        if (
            isinstance(base_delay_seconds, bool)
            or not isinstance(base_delay_seconds, (int, float))
            or not math.isfinite(base_delay_seconds)
            or base_delay_seconds < 0
        ):
            raise PaymosConfigurationError("base_delay_seconds must be a non-negative finite number.")

        if client is not None and transport is not None:
            raise PaymosConfigurationError("Pass either 'client' or 'transport', not both.")
        if client is not None:
            _validate_injected_httpx_client(client, locked_base_url=self.base_url)
        if transport is not None:
            if not isinstance(transport, httpx.AsyncBaseTransport):
                raise PaymosConfigurationError(
                    "transport must be an httpx.AsyncBaseTransport instance or None."
                )
            _validate_transport_security(
                transport,
                locked_base_url=self.base_url,
                owner_label="Injected httpx.AsyncBaseTransport",
            )

        self._api_key = api_key
        self._api_secret = api_secret
        self.allow_loopback_http = allow_loopback_http
        self.auto_decompress = auto_decompress
        self.timeout_seconds = float(timeout_seconds)
        self.max_response_bytes = max_response_bytes
        self.max_retries = max_retries
        self.base_delay_seconds = float(base_delay_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._monotonic: Callable[[], float] = (
            monotonic if monotonic is not None else trio.current_time
        )
        self._base_origin = urlsplit(self.base_url)
        self._client: httpx.AsyncClient | None = client
        self._transport: httpx.AsyncBaseTransport | None = transport
        self._owns_client: bool = client is None

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(base_url={self.base_url!r}, "
            f"key={self.key_metadata.masked_key!r}, "
            f"role={self.key_metadata.role.value!r}, "
            f"env={self.key_metadata.environment.value!r})"
        )

    def __str__(self) -> str:
        return repr(self)

    @property
    def api_key(self) -> str:
        return self._api_key

    @property
    def is_sandbox(self) -> bool:
        """Return ``True`` iff this client is configured with a Sandbox (``*_test_*``) credential."""
        return self.key_metadata.environment == KeyEnvironment.SANDBOX

    @property
    def is_live(self) -> bool:
        """Return ``True`` iff this client is configured with a Production (``*_live_*``) credential."""
        return self.key_metadata.environment == KeyEnvironment.LIVE

    @property
    def key_role(self) -> KeyRole:
        """Return :class:`KeyRole` (``PAYMENT`` for ``pk_*`` or ``PAYOUT`` for ``rk_*``)."""
        return self.key_metadata.role

    @property
    def _secrets(self) -> tuple[str, str]:
        return (self._api_key, self._api_secret)

    def _require_payment_key(self, operation: str) -> None:
        if self.key_metadata.role != KeyRole.PAYMENT:
            raise PaymosAuthError(
                f"{operation} requires a Payment API key (pk_live_* or pk_test_*), "
                f"not {self.key_metadata.masked_key}."
            )

    def _require_payout_key(self, operation: str) -> None:
        if self.key_metadata.role != KeyRole.PAYOUT:
            raise PaymosAuthError(
                f"{operation} requires a Payout API key (rk_live_* or rk_test_*), "
                f"not {self.key_metadata.masked_key}."
            )

    def _require_sandbox_key(self, operation: str) -> None:
        if not self.is_sandbox:
            raise PaymosAuthError(
                f"{operation} is a Sandbox simulation route (/v1/sandbox/...) and requires a *_test_* key."
            )

    def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = _create_managed_async_client(transport=self._transport)
            self._owns_client = True
        elif self._client.is_closed:
            if self._owns_client:
                self._client = _create_managed_async_client(transport=self._transport)
            else:
                raise PaymosError("Injected httpx.AsyncClient is closed.")
        if not self._owns_client:
            _validate_injected_httpx_client(self._client, locked_base_url=self.base_url)
        return self._client

    async def __aenter__(self) -> PaymosTrioClient:
        self._ensure_client()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the internally managed ``httpx.AsyncClient`` (never closes caller-injected clients)."""
        if self._owns_client and self._client is not None:
            client = self._client
            self._client = None
            if not client.is_closed:
                with trio.CancelScope(shield=True):
                    await client.aclose()

    def _prepare_request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | str | None,
        payload: Mapping[str, Any] | None,
        max_retries: int | None,
    ) -> tuple[str, str, str, str, bytes | None, bool, int]:
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosValidationError("HTTP method must be a non-empty ASCII alphabetic token.")
        upper_method = method.upper()

        try:
            clean_path = validate_api_path(path)
            query_str = canonicalize_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosValidationError(str(exc), secrets=self._secrets) from exc

        unsigned = False
        try:
            if is_unsigned_route(clean_path):
                if upper_method != "GET":
                    raise PaymosValidationError("GET /v1/time only supports HTTP GET.")
                unsigned = True
            else:
                validate_key_for_route(self.key_metadata, clean_path)
        except ValueError as exc:
            msg = str(exc)
            if "require a" in msg or "requires a" in msg or "Payout key" in msg or "Payment key" in msg or "Sandbox routes" in msg:
                raise PaymosAuthError(msg, secrets=self._secrets) from exc
            raise PaymosValidationError(msg, secrets=self._secrets) from exc

        if payload is None:
            body_bytes: bytes | None = None
        else:
            if not isinstance(payload, Mapping):
                raise PaymosValidationError("Request payload must be a JSON object mapping or None.")
            try:
                body_text = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                body_bytes = body_text.encode("utf-8")
            except (TypeError, ValueError, UnicodeEncodeError) as exc:
                raise PaymosValidationError(
                    "Request payload could not be serialized to strict JSON.",
                    secrets=self._secrets,
                ) from exc

        url = f"{self.base_url}{clean_path}{query_str}"
        parsed_target = urlsplit(url)
        if (
            parsed_target.scheme != self._base_origin.scheme
            or parsed_target.netloc != self._base_origin.netloc
        ):
            raise PaymosConfigurationError(
                "Constructed request URL does not match configured origin."
            )

        retries = self.max_retries if max_retries is None else max_retries
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise PaymosValidationError("max_retries must be a non-negative integer.")

        return upper_method, clean_path, query_str, url, body_bytes, unsigned, retries

    def _build_attempt_headers(
        self,
        upper_method: str,
        clean_path: str,
        query_str: str,
        body_bytes: bytes | None,
        *,
        unsigned: bool,
    ) -> dict[str, str]:
        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"
        if not unsigned:
            ts = int(self._clock())
            signed = sign_request(
                self._api_key,
                self._api_secret,
                ts,
                upper_method,
                clean_path,
                query_str,
                body_bytes,
                base_url=self.base_url,
                allow_loopback_http=self.allow_loopback_http,
            )
            headers.update(signed.headers)
        return headers

    def _decode_success_body(self, response: _WireResponse, *, reject_floats: bool = False) -> Any:
        if not response.body or not response.body.strip():
            return {}
        try:
            return strict_json_loads(
                response.body,
                max_body_bytes=self.max_response_bytes,
                reject_floats=reject_floats,
            )
        except WebhookError as exc:
            if reject_floats:
                raise PaymosError(
                    "Paymos API returned invalid strict RFC 8259 JSON or disallowed raw floats."
                ) from exc
            raise PaymosError("Paymos API returned invalid strict RFC 8259 JSON.") from exc

    async def request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | str | None = None,
        payload: Mapping[str, Any] | None = None,
        max_retries: int | None = None,
        timeout_seconds: float | None = None,
        _reject_floats: bool = False,
    ) -> Any:
        """Execute a Paymos Merchant API v1 request inside Trio structured cancellation scopes."""
        upper_method, clean_path, query_str, url, body_bytes, unsigned, retries = (
            self._prepare_request(
                method,
                path,
                query=query,
                payload=payload,
                max_retries=max_retries,
            )
        )
        if timeout_seconds is None:
            effective_timeout = self.timeout_seconds
        else:
            if (
                isinstance(timeout_seconds, bool)
                or not isinstance(timeout_seconds, (int, float))
                or not math.isfinite(timeout_seconds)
                or timeout_seconds <= 0.0
            ):
                raise PaymosValidationError("timeout_seconds must be a positive finite number.")
            effective_timeout = float(timeout_seconds)

        client = self._ensure_client()
        overall_deadline = self._monotonic() + effective_timeout

        for attempt in range(retries + 1):
            remaining = overall_deadline - self._monotonic()
            if remaining <= 0.0:
                raise PaymosTimeoutError("Paymos API request exceeded overall Trio deadline.")

            try:
                attempt_headers = self._build_attempt_headers(
                    upper_method,
                    clean_path,
                    query_str,
                    body_bytes,
                    unsigned=unsigned,
                )
            except ValueError as exc:
                raise PaymosValidationError(str(exc), secrets=self._secrets) from exc

            try:
                response = await _execute_trio_request(
                    client,
                    upper_method,
                    url,
                    attempt_headers,
                    body_bytes,
                    overall_deadline=overall_deadline,
                    max_response_bytes=self.max_response_bytes,
                    auto_decompress=self.auto_decompress,
                    monotonic=self._monotonic,
                    clear_cookies=True,
                    secrets=self._secrets,
                )
            except (PaymosRedirectError, PaymosResponseTooLargeError, PaymosConfigurationError):
                raise
            except (PaymosTimeoutError, httpx.HTTPError, OSError) as exc:
                if attempt < retries and _is_idempotent_method(upper_method):
                    rem_after = overall_deadline - self._monotonic()
                    delay = min(self.base_delay_seconds * (2**attempt), MAX_RETRY_DELAY_SECONDS)
                    if rem_after > 0.0 and delay < rem_after:
                        if delay > 0.0:
                            await trio.sleep(delay)
                        continue
                if isinstance(exc, PaymosTimeoutError):
                    raise
                raise PaymosError(
                    f"Paymos API transport failure: {type(exc).__name__}",
                    secrets=self._secrets,
                ) from exc

            if 300 <= response.status <= 399:
                raise PaymosRedirectError(
                    response.status,
                    headers=response.headers,
                    secrets=self._secrets,
                )

            should_retry = (
                response.status == 429 and _is_retryable_429_method(upper_method)
            ) or (500 <= response.status <= 599 and _is_idempotent_method(upper_method))

            if attempt < retries and should_retry:
                rem_after = overall_deadline - self._monotonic()
                retry_after = parse_retry_after_seconds(response.headers, now=self._clock())
                backoff = self.base_delay_seconds * (2**attempt)
                delay = min(max(backoff, retry_after or 0.0), MAX_RETRY_DELAY_SECONDS)
                if rem_after > 0.0 and delay < rem_after:
                    if delay > 0.0:
                        await trio.sleep(delay)
                    continue

            if not (200 <= response.status < 300):
                raise PaymosHttpError(
                    response.status,
                    response.body,
                    response.headers,
                    secrets=self._secrets,
                )

            return self._decode_success_body(response, reject_floats=_reject_floats)

        raise AssertionError("unreachable")  # pragma: no cover

    # -----------------------------------------------------------------------
    # System time (unsigned)
    # -----------------------------------------------------------------------

    async def get_time(self) -> dict[str, Any]:
        """Fetch Paymos server Unix time via unsigned ``GET /v1/time``."""
        result = await self.request("GET", "/v1/time")
        return _validate_server_time_payload(result)

    get_server_time = get_time

    # -----------------------------------------------------------------------
    # Invoices (Payment key pk_* ONLY)
    # -----------------------------------------------------------------------

    async def create_invoice(
        self,
        project_id: str | None = None,
        amount: Decimal | str | int | None = None,
        currency: str | None = None,
        *,
        external_order_id: str,
        network: str | None = None,
        customer_fee_percent: int | None = None,
        client_id: str | None = None,
        products: Sequence[Mapping[str, Any]] | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        """Create an invoice via ``POST /v1/invoices`` (Payment key ``pk_*`` ONLY).

        Validates ``prj_*``, exact minor-unit decimal string formatting for all 50
        currencies, returned ``is_test == self.is_sandbox``, and returned Hosted
        Checkout URL strictly allowlisted and bound to the returned ``invoice_id``.
        """
        self._require_payment_key("create_invoice")
        resolved_project = project_id if project_id is not None else self.project_id
        if resolved_project is None:
            raise PaymosValidationError("project_id is required to create an invoice.")
        if amount is None:
            raise PaymosValidationError("amount is required to create an invoice.")
        if currency is None:
            raise PaymosValidationError("currency is required to create an invoice.")
        body = build_invoice_payload(
            project_id=resolved_project,
            amount=amount,
            currency=currency,
            external_order_id=external_order_id,
            network=network,
            customer_fee_percent=customer_fee_percent,
            client_id=client_id,
            products=products,
            **extra,
        )
        result = await self.request("POST", "/v1/invoices", payload=body, _reject_floats=True)
        return _validate_invoice_response(
            result,
            expected_is_test=self.is_sandbox,
            require_checkout_url=True,
            endpoint_label="POST /v1/invoices",
        )

    async def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        """Fetch an invoice via ``GET /v1/invoices/{id}`` (Payment key ``pk_*`` ONLY)."""
        self._require_payment_key("get_invoice")
        try:
            clean_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = await self.request(
            "GET",
            f"/v1/invoices/{encode_path_segment(clean_id)}",
            _reject_floats=True,
        )
        return _validate_invoice_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_invoice_id=clean_id,
            require_checkout_url=False,
            endpoint_label="GET /v1/invoices/{id}",
        )

    async def list_invoices(
        self,
        *,
        project_id: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """List invoices via ``GET /v1/invoices`` (Unix seconds for ``created_from``/``created_to``)."""
        self._require_payment_key("list_invoices")
        filters = _build_invoice_list_filters(
            project_id=project_id,
            limit=limit,
            cursor=cursor,
            status=status,
            external_order_id=external_order_id,
            created_from=created_from,
            created_to=created_to,
        )
        result = await self.request("GET", "/v1/invoices", query=filters, _reject_floats=True)
        if not isinstance(result, dict):
            raise PaymosError("GET /v1/invoices response must be a JSON object.")
        items = result.get("items")
        if items is not None:
            if not isinstance(items, list):
                raise PaymosError("GET /v1/invoices response 'items' must be a list.")
            for item in items:
                _validate_invoice_response(
                    item,
                    expected_is_test=self.is_sandbox,
                    require_checkout_url=False,
                    endpoint_label="GET /v1/invoices",
                )
        return result

    async def iter_invoices(
        self,
        *,
        project_id: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
        limit: int | None = 100,
        cursor: str | None = None,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> AsyncIterator[dict[str, Any]]:
        """Async-iterate across bounded cursor pages of ``GET /v1/invoices`` rejecting repeated cursors."""
        self._require_payment_key("iter_invoices")
        limit_pages = _validate_max_pages(max_pages)
        next_cur = cursor
        seen_cursors: set[str] = set()
        if isinstance(next_cur, str) and next_cur:
            seen_cursors.add(next_cur)

        for _ in range(limit_pages):
            page = await self.list_invoices(
                project_id=project_id,
                status=status,
                external_order_id=external_order_id,
                created_from=created_from,
                created_to=created_to,
                limit=limit,
                cursor=next_cur,
            )
            items = page.get("items")
            if not isinstance(items, list):
                raise PaymosError("Paginated GET /v1/invoices response must contain an 'items' list.")
            for item in items:
                if not isinstance(item, dict):
                    raise PaymosError("Each item in GET /v1/invoices must be a JSON object.")
                yield item
            raw_next = page.get("next_cursor")
            if raw_next is None or raw_next == "":
                return
            if not isinstance(raw_next, str):
                raise PaymosError("Paginated GET /v1/invoices 'next_cursor' must be a string or null.")
            if raw_next in seen_cursors:
                raise PaymosError("Paymos API returned the same pagination cursor twice.")
            seen_cursors.add(raw_next)
            next_cur = raw_next

    async def cancel_invoice(
        self,
        invoice_id: str,
        *,
        reason: str = "Cancelled by merchant",
    ) -> dict[str, Any]:
        """Cancel an invoice via ``POST /v1/invoices/{id}/cancel`` (Payment key ``pk_*`` ONLY)."""
        self._require_payment_key("cancel_invoice")
        try:
            clean_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        clean_reason = _validate_cancel_reason(reason)
        result = await self.request(
            "POST",
            f"/v1/invoices/{encode_path_segment(clean_id)}/cancel",
            payload={"reason": clean_reason},
            _reject_floats=True,
        )
        return _validate_invoice_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_invoice_id=clean_id,
            require_checkout_url=False,
            endpoint_label="POST /v1/invoices/{id}/cancel",
        )

    async def confirm_payment(
        self,
        invoice_id: str,
        *,
        currency: str,
        network: str,
    ) -> dict[str, Any]:
        """Lock crypto asset and deposit network via ``POST /v1/invoices/{id}/confirm-payment``."""
        self._require_payment_key("confirm_payment")
        try:
            clean_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        clean_currency = _require_non_empty_str(currency, "currency").upper()
        if not is_crypto_currency(clean_currency):
            raise PaymosValidationError(
                "currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT."
            )
        clean_network = _require_non_empty_str(network, "network").upper()
        if not is_deposit_network(clean_network):
            raise PaymosValidationError(
                "network must be one of the 13 supported Paymos deposit networks."
            )
        result = await self.request(
            "POST",
            f"/v1/invoices/{encode_path_segment(clean_id)}/confirm-payment",
            payload={"currency": clean_currency, "network": clean_network},
            _reject_floats=True,
        )
        return _validate_invoice_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_invoice_id=clean_id,
            require_checkout_url=False,
            endpoint_label="POST /v1/invoices/{id}/confirm-payment",
        )

    async def simulate_invoice_payment(self, invoice_id: str, *, stage: str) -> dict[str, Any]:
        """Simulate a Sandbox invoice payment via ``POST /v1/sandbox/invoices/{id}/simulate-payment`` (``pk_test_*`` ONLY)."""
        self._require_payment_key("simulate_invoice_payment")
        self._require_sandbox_key("simulate_invoice_payment")
        try:
            clean_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        if not isinstance(stage, str) or stage not in _SIMULATE_INVOICE_STAGES:
            raise PaymosValidationError(
                "stage must be one of: 'paid', 'overpaid', 'underpay', 'cancel', 'paid_late'."
            )
        result = await self.request(
            "POST",
            f"/v1/sandbox/invoices/{encode_path_segment(clean_id)}/simulate-payment",
            payload={"stage": stage},
            _reject_floats=True,
        )
        return _validate_invoice_response(
            result,
            expected_is_test=True,
            expected_invoice_id=clean_id,
            require_checkout_url=False,
            endpoint_label="POST /v1/sandbox/invoices/{id}/simulate-payment",
        )

    # -----------------------------------------------------------------------
    # Refunds (Payment key pk_* ONLY; strictly server-calculated)
    # -----------------------------------------------------------------------

    async def create_refund(
        self,
        invoice_id: str,
        *,
        mode: str = "full",
        external_order_id: str,
        **extra: Any,
    ) -> dict[str, Any]:
        """Create a server-calculated refund via ``POST /v1/refunds`` (Payment key ``pk_*`` ONLY).

        Sends strictly ``{ invoice_id, mode, external_order_id }`` and rejects
        client-calculated ``amount``, ``currency``, ``network``, ``destination_address``,
        ``address``, or ``parts``.
        """
        self._require_payment_key("create_refund")
        body = build_refund_payload(
            invoice_id=invoice_id,
            mode=mode,
            external_order_id=external_order_id,
            **extra,
        )
        result = await self.request("POST", "/v1/refunds", payload=body, _reject_floats=True)
        return _validate_refund_response(
            result,
            expected_is_test=self.is_sandbox,
            endpoint_label="POST /v1/refunds",
        )

    async def get_refund(self, refund_id: str) -> dict[str, Any]:
        """Fetch a refund by ``wdr_*`` identifier via ``GET /v1/refunds/{id}`` (``pk_*`` ONLY)."""
        self._require_payment_key("get_refund")
        try:
            clean_id = validate_withdrawal_id(refund_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = await self.request(
            "GET",
            f"/v1/refunds/{encode_path_segment(clean_id)}",
            _reject_floats=True,
        )
        return _validate_refund_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_refund_id=clean_id,
            endpoint_label="GET /v1/refunds/{id}",
        )

    async def list_refunds(
        self,
        *,
        invoice_id: str | None = None,
        status: str | Sequence[str] | None = None,
        created_from: str | None = None,
        created_to: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """List refunds via ``GET /v1/refunds`` (RFC 3339 ``created_from``/``created_to``)."""
        self._require_payment_key("list_refunds")
        filters = _build_refund_list_filters(
            invoice_id=invoice_id,
            status=status,
            created_from=created_from,
            created_to=created_to,
            cursor=cursor,
            limit=limit,
        )
        result = await self.request("GET", "/v1/refunds", query=filters, _reject_floats=True)
        if not isinstance(result, dict):
            raise PaymosError("GET /v1/refunds response must be a JSON object.")
        items = result.get("items")
        if items is not None:
            if not isinstance(items, list):
                raise PaymosError("GET /v1/refunds response 'items' must be a list.")
            for item in items:
                _validate_refund_response(
                    item,
                    expected_is_test=self.is_sandbox,
                    endpoint_label="GET /v1/refunds",
                )
        return result

    async def simulate_refund(self, refund_id: str, *, status: str) -> dict[str, Any]:
        """Simulate a Sandbox refund outcome via ``POST /v1/sandbox/refunds/{id}/simulate`` (``pk_test_*`` ONLY)."""
        self._require_payment_key("simulate_refund")
        self._require_sandbox_key("simulate_refund")
        try:
            clean_id = validate_withdrawal_id(refund_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        if not isinstance(status, str) or status not in _SIMULATE_REFUND_STATUSES:
            raise PaymosValidationError(
                "status must be one of: 'completed', 'failed', 'cancelled'."
            )
        result = await self.request(
            "POST",
            f"/v1/sandbox/refunds/{encode_path_segment(clean_id)}/simulate",
            payload={"status": status},
            _reject_floats=True,
        )
        return _validate_refund_response(
            result,
            expected_is_test=True,
            expected_refund_id=clean_id,
            endpoint_label="POST /v1/sandbox/refunds/{id}/simulate",
        )

    # -----------------------------------------------------------------------
    # Payment Channels (Payment key pk_* ONLY; strictly 11 networks, never NEAR/SUI)
    # -----------------------------------------------------------------------

    async def list_payment_channels(
        self,
        *,
        project_id: str | None = None,
        status: str | Sequence[str] | None = None,
        external_id: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """List Payment Channels via ``GET /v1/payment-channels`` (validating 11-network allowlist)."""
        self._require_payment_key("list_payment_channels")
        filters = _build_payment_channel_list_filters(
            project_id=project_id,
            status=status,
            external_id=external_id,
            cursor=cursor,
            limit=limit,
        )
        result = await self.request(
            "GET",
            "/v1/payment-channels",
            query=filters,
        )
        if not isinstance(result, dict):
            raise PaymosError("GET /v1/payment-channels response must be a JSON object.")
        _validate_payment_channel_numeric_fields(
            result, endpoint_label="GET /v1/payment-channels"
        )
        items = result.get("items")
        if items is not None:
            if not isinstance(items, list):
                raise PaymosError("GET /v1/payment-channels response 'items' must be a list.")
            for item in items:
                _validate_payment_channel_response(
                    item,
                    expected_is_test=self.is_sandbox,
                    endpoint_label="GET /v1/payment-channels",
                )
        return result

    async def create_payment_channel(
        self,
        project_id: str | None = None,
        external_id: str | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        """Create or fetch a Payment Channel via ``POST /v1/payment-channels`` (``pk_*`` ONLY).

        Rejects deposit-only networks (``NEAR``/``SUI``) and validates returned
        channel networks strictly against the 11 Payment Channel networks.
        """
        self._require_payment_key("create_payment_channel")
        resolved_project = project_id if project_id is not None else self.project_id
        if resolved_project is None:
            raise PaymosValidationError("project_id is required to create a payment channel.")
        if external_id is None:
            raise PaymosValidationError("external_id is required to create a payment channel.")
        body = build_payment_channel_payload(
            project_id=resolved_project,
            external_id=external_id,
            **extra,
        )
        result = await self.request(
            "POST",
            "/v1/payment-channels",
            payload=body,
        )
        return _validate_payment_channel_response(
            result,
            expected_is_test=self.is_sandbox,
            endpoint_label="POST /v1/payment-channels",
        )

    async def get_payment_channel(self, channel_id: str) -> dict[str, Any]:
        """Fetch a Payment Channel via ``GET /v1/payment-channels/{id}`` (``pc_*``)."""
        self._require_payment_key("get_payment_channel")
        try:
            clean_id = validate_payment_channel_id(channel_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = await self.request(
            "GET",
            f"/v1/payment-channels/{encode_path_segment(clean_id)}",
        )
        return _validate_payment_channel_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_channel_id=clean_id,
            endpoint_label="GET /v1/payment-channels/{id}",
        )

    async def block_payment_channel(self, channel_id: str) -> dict[str, Any]:
        """Block a Payment Channel via ``POST /v1/payment-channels/{id}/block``."""
        self._require_payment_key("block_payment_channel")
        try:
            clean_id = validate_payment_channel_id(channel_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = await self.request(
            "POST",
            f"/v1/payment-channels/{encode_path_segment(clean_id)}/block",
        )
        return _validate_payment_channel_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_channel_id=clean_id,
            endpoint_label="POST /v1/payment-channels/{id}/block",
        )

    async def unblock_payment_channel(self, channel_id: str) -> dict[str, Any]:
        """Unblock a Payment Channel via ``POST /v1/payment-channels/{id}/unblock``."""
        self._require_payment_key("unblock_payment_channel")
        try:
            clean_id = validate_payment_channel_id(channel_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = await self.request(
            "POST",
            f"/v1/payment-channels/{encode_path_segment(clean_id)}/unblock",
        )
        return _validate_payment_channel_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_channel_id=clean_id,
            endpoint_label="POST /v1/payment-channels/{id}/unblock",
        )

    async def list_payment_channel_deposits(
        self,
        *,
        project_id: str | None = None,
        payment_channel_id: str | None = None,
        confirmed_from: int | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Poll confirmed Payment Channel deposits via ``GET /v1/payment-channel-deposits`` (``pk_*`` ONLY)."""
        self._require_payment_key("list_payment_channel_deposits")
        filters = _build_payment_channel_deposit_list_filters(
            project_id=project_id,
            payment_channel_id=payment_channel_id,
            confirmed_from=confirmed_from,
            cursor=cursor,
            limit=limit,
        )
        result = await self.request(
            "GET",
            "/v1/payment-channel-deposits",
            query=filters,
        )
        if not isinstance(result, dict):
            raise PaymosError("GET /v1/payment-channel-deposits response must be a JSON object.")
        _validate_payment_channel_numeric_fields(
            result, endpoint_label="GET /v1/payment-channel-deposits"
        )
        items = result.get("items")
        if items is not None:
            if not isinstance(items, list):
                raise PaymosError("GET /v1/payment-channel-deposits response 'items' must be a list.")
            for item in items:
                _validate_payment_channel_deposit_response(
                    item,
                    expected_is_test=self.is_sandbox,
                    endpoint_label="GET /v1/payment-channel-deposits",
                )
        return result

    async def get_payment_channel_deposit(self, deposit_id: str) -> dict[str, Any]:
        """Fetch a Payment Channel deposit via ``GET /v1/payment-channel-deposits/{id}`` (``pcd_*``)."""
        self._require_payment_key("get_payment_channel_deposit")
        try:
            clean_id = validate_payment_channel_deposit_id(deposit_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = await self.request(
            "GET",
            f"/v1/payment-channel-deposits/{encode_path_segment(clean_id)}",
        )
        return _validate_payment_channel_deposit_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_deposit_id=clean_id,
            endpoint_label="GET /v1/payment-channel-deposits/{id}",
        )

    async def simulate_payment_channel_deposit(
        self,
        channel_id: str,
        *,
        amount: Decimal | str | int,
        currency: str,
        network: str,
        stage: str | None = None,
    ) -> dict[str, Any]:
        """Simulate a Sandbox Payment Channel deposit via ``POST /v1/sandbox/payment-channels/{id}/simulate-deposit``.

        Strictly enforces the 11 Payment Channel networks (rejects deposit-only ``NEAR`` and ``SUI``)
        and supports on-chain crypto precision up to 18 decimal places.
        """
        self._require_payment_key("simulate_payment_channel_deposit")
        self._require_sandbox_key("simulate_payment_channel_deposit")
        try:
            clean_id = validate_payment_channel_id(channel_id)
            clean_network = validate_payment_channel_network(network)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc

        clean_currency = _require_non_empty_str(currency, "currency").upper()
        if not is_crypto_currency(clean_currency):
            raise PaymosValidationError(
                "currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT."
            )
        formatted_amount = _format_onchain_crypto_amount(
            amount, label="Simulated deposit amount"
        )

        payload: dict[str, Any] = {
            "amount": formatted_amount,
            "currency": clean_currency,
            "network": clean_network,
        }
        if stage is not None:
            if not isinstance(stage, str) or stage not in _SIMULATE_DEPOSIT_STAGES:
                raise PaymosValidationError(
                    "stage must be one of: 'confirming', 'reorged', 'confirmed'."
                )
            payload["stage"] = stage

        result = await self.request(
            "POST",
            f"/v1/sandbox/payment-channels/{encode_path_segment(clean_id)}/simulate-deposit",
            payload=payload,
        )
        return _validate_payment_channel_deposit_response(
            result,
            expected_is_test=True,
            endpoint_label="POST /v1/sandbox/payment-channels/{id}/simulate-deposit",
        )

    # -----------------------------------------------------------------------
    # Balances & Withdrawals (Payout key rk_* ONLY)
    # -----------------------------------------------------------------------

    async def get_balances(self) -> list[dict[str, str]]:
        """Fetch unified merchant balances via ``GET /v1/balances`` (Payout key ``rk_*`` ONLY).

        Raises :class:`PaymosAuthError` immediately before any HTTP call if invoked
        with a Payment key (``pk_*``).
        """
        self._require_payout_key("get_balances")
        result = await self.request("GET", "/v1/balances", _reject_floats=True)
        return validate_balances_response(result)

    async def create_withdrawal(
        self,
        *,
        destination_address: str,
        network: str,
        currency: str,
        amount: Decimal | str | int,
        external_order_id: str,
        **extra: Any,
    ) -> dict[str, Any]:
        """Create a withdrawal via ``POST /v1/withdrawals`` (Payout key ``rk_*`` ONLY; rejects ``NEAR``/``SUI``)."""
        self._require_payout_key("create_withdrawal")
        body = build_withdrawal_payload(
            destination_address=destination_address,
            network=network,
            currency=currency,
            amount=amount,
            external_order_id=external_order_id,
            **extra,
        )
        result = await self.request("POST", "/v1/withdrawals", payload=body, _reject_floats=True)
        return _validate_withdrawal_response(
            result,
            expected_is_test=self.is_sandbox,
            endpoint_label="POST /v1/withdrawals",
        )

    async def get_withdrawal(self, withdrawal_id: str) -> dict[str, Any]:
        """Fetch a withdrawal via ``GET /v1/withdrawals/{id}`` (Payout key ``rk_*`` ONLY)."""
        self._require_payout_key("get_withdrawal")
        try:
            clean_id = validate_withdrawal_id(withdrawal_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = await self.request(
            "GET",
            f"/v1/withdrawals/{encode_path_segment(clean_id)}",
            _reject_floats=True,
        )
        return _validate_withdrawal_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_withdrawal_id=clean_id,
            endpoint_label="GET /v1/withdrawals/{id}",
        )

    async def list_withdrawals(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
    ) -> dict[str, Any]:
        """List withdrawals via ``GET /v1/withdrawals`` (Payout key ``rk_*`` ONLY)."""
        self._require_payout_key("list_withdrawals")
        filters = _build_withdrawal_list_filters(
            limit=limit,
            cursor=cursor,
            status=status,
            external_order_id=external_order_id,
            created_from=created_from,
            created_to=created_to,
        )
        result = await self.request("GET", "/v1/withdrawals", query=filters, _reject_floats=True)
        if not isinstance(result, dict):
            raise PaymosError("GET /v1/withdrawals response must be a JSON object.")
        items = result.get("items")
        if items is not None:
            if not isinstance(items, list):
                raise PaymosError("GET /v1/withdrawals response 'items' must be a list.")
            for item in items:
                _validate_withdrawal_response(
                    item,
                    expected_is_test=self.is_sandbox,
                    endpoint_label="GET /v1/withdrawals",
                )
        return result

    async def cancel_withdrawal(
        self,
        withdrawal_id: str,
        *,
        reason: str = "Cancelled by merchant",
    ) -> dict[str, Any]:
        """Cancel a withdrawal via ``POST /v1/withdrawals/{id}/cancel`` (Payout key ``rk_*`` ONLY)."""
        self._require_payout_key("cancel_withdrawal")
        try:
            clean_id = validate_withdrawal_id(withdrawal_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        clean_reason = _validate_cancel_reason(reason)
        result = await self.request(
            "POST",
            f"/v1/withdrawals/{encode_path_segment(clean_id)}/cancel",
            payload={"reason": clean_reason},
            _reject_floats=True,
        )
        return _validate_withdrawal_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_withdrawal_id=clean_id,
            endpoint_label="POST /v1/withdrawals/{id}/cancel",
        )

    async def simulate_withdrawal_completion(self, withdrawal_id: str) -> dict[str, Any]:
        """Simulate Sandbox withdrawal completion via ``POST /v1/sandbox/withdrawals/{id}/simulate-completion`` (``rk_test_*`` ONLY)."""
        self._require_payout_key("simulate_withdrawal_completion")
        self._require_sandbox_key("simulate_withdrawal_completion")
        try:
            clean_id = validate_withdrawal_id(withdrawal_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = await self.request(
            "POST",
            f"/v1/sandbox/withdrawals/{encode_path_segment(clean_id)}/simulate-completion",
            _reject_floats=True,
        )
        return _validate_withdrawal_response(
            result,
            expected_is_test=True,
            expected_withdrawal_id=clean_id,
            endpoint_label="POST /v1/sandbox/withdrawals/{id}/simulate-completion",
        )
