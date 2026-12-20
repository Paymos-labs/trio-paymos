"""Canonical catalog, origin lock, Hosted Checkout URL allowlist, ID validators, and signer tests."""

from __future__ import annotations

from decimal import Decimal

import pytest

from trio_paymos.catalog import (
    API_BASE_URL,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    InvoiceStatus,
    asset_kind,
    build_hosted_checkout_url,
    can_transition_invoice_status,
    format_amount_for_currency,
    format_minor_amount,
    is_gold_backed_asset,
    is_payment_channel_network,
    is_stablecoin,
    validate_api_base_url,
    validate_hosted_checkout_url,
    validate_payment_channel_deposit_id,
    validate_payment_channel_id,
    validate_payment_channel_network,
    validate_prefixed_invoice_id,
    validate_project_id,
    validate_withdrawal_id,
    validate_withdrawal_network,
)
from trio_paymos.signer import sign_request


def test_canonical_assets_fiats_networks_statuses_and_events() -> None:
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert len(CRYPTO_CURRENCIES) == 5
    assert is_stablecoin("USDT") is True
    assert "XAUT" not in STABLECOINS
    gold_code = "XAUT"
    assert is_stablecoin(gold_code) is False
    assert is_gold_backed_asset(gold_code) is True
    assert asset_kind("USDT") == "stablecoin"
    assert asset_kind("XAUT") == "gold_backed"
    assert asset_kind("USD") == "fiat"

    assert len(FIAT_CURRENCIES) == 45
    assert len(SUPPORTED_CURRENCIES) == 50
    assert {c for c, dp in FIAT_MINOR_UNITS.items() if dp == 0} == {"JPY", "KRW", "VND", "CLP"}
    assert {c for c, dp in FIAT_MINOR_UNITS.items() if dp == 3} == {"BHD", "KWD"}
    assert sum(1 for dp in FIAT_MINOR_UNITS.values() if dp == 2) == 39

    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert PAYMENT_CHANNEL_NETWORKS == WITHDRAWAL_NETWORKS
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    for net in DEPOSIT_ONLY_NETWORKS:
        assert net in DEPOSIT_NETWORKS
        assert is_payment_channel_network(net) is False
        with pytest.raises(ValueError):
            validate_payment_channel_network(net)
        with pytest.raises(ValueError):
            validate_withdrawal_network(net)

    assert len(INVOICE_STATUSES) == 9
    assert len(WEBHOOK_EVENTS) == 18


def test_exact_minor_amount_and_decimal_formatting_zero_floats() -> None:
    assert format_minor_amount(100, "JPY") == "100"
    assert format_minor_amount(1050, "USD") == "10.50"
    assert format_minor_amount(1050, "USDT") == "10.50"
    assert format_minor_amount(1250, "KWD") == "1.250"
    assert format_minor_amount(50000, "XAUT") == "0.050000"

    assert format_amount_for_currency("100", "JPY") == "100"
    assert format_amount_for_currency(Decimal("1.25"), "KWD") == "1.250"
    assert format_amount_for_currency(Decimal("0.05"), "XAUT") == "0.050000"
    assert format_amount_for_currency(10, "USDC") == "10.00"

    # Floats, bools, excess decimals rejected
    with pytest.raises(ValueError):
        format_amount_for_currency(10.5, "USD")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        format_amount_for_currency(True, "USD")
    with pytest.raises(ValueError):
        format_amount_for_currency("10.5", "JPY")
    with pytest.raises(ValueError):
        format_amount_for_currency("10.123", "USDT")
    with pytest.raises(TypeError):
        format_minor_amount(True, "USD")  # type: ignore[arg-type]


def test_monotonic_invoice_transitions() -> None:
    assert can_transition_invoice_status(InvoiceStatus.AWAITING_CLIENT, InvoiceStatus.AWAITING_PAYMENT)
    assert can_transition_invoice_status(InvoiceStatus.AWAITING_PAYMENT, InvoiceStatus.CONFIRMING)
    assert can_transition_invoice_status(InvoiceStatus.CONFIRMING, InvoiceStatus.PAID)
    assert can_transition_invoice_status(InvoiceStatus.CONFIRMING, InvoiceStatus.UNDERPAID_WAITING)
    assert not can_transition_invoice_status(InvoiceStatus.CONFIRMING, InvoiceStatus.AWAITING_PAYMENT)
    assert not can_transition_invoice_status(InvoiceStatus.PAID, InvoiceStatus.CONFIRMING)
    assert not can_transition_invoice_status(InvoiceStatus.EXPIRED, InvoiceStatus.PAID)
    assert not can_transition_invoice_status(InvoiceStatus.UNDERPAID, InvoiceStatus.PAID)


def test_api_origin_lock_and_strict_canonical_loopback() -> None:
    assert validate_api_base_url() == API_BASE_URL
    assert validate_api_base_url("https://api.paymos.io/") == API_BASE_URL

    # Loopback requires strict bool True (not truthy 1/"yes")
    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8080")
    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=1)  # type: ignore[arg-type]

    assert validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=True) == "http://127.0.0.1:8080"
    assert validate_api_base_url("http://localhost:9000", allow_loopback_http=True) == "http://localhost:9000"
    assert validate_api_base_url("http://[::1]:8443", allow_loopback_http=True) == "http://[::1]:8443"

    # Non-canonical loopback or foreign origins strictly rejected
    for bad_url in (
        "http://127.0.0.2:8080",
        "http://127.1:8080",
        "http://0177.0.0.1:8080",
        "http://[::ffff:127.0.0.1]:8080",
        "http://localhost.:8080",
        "https://evil.example.com",
        "https://api.paymos.io:443",
        "https://api.paymos.io/v1",
        "http://api.paymos.io",
    ):
        with pytest.raises(ValueError):
            validate_api_base_url(bad_url, allow_loopback_http=True)


def test_hosted_checkout_allowlist_binding_and_prefixed_id_validators() -> None:
    url_full = build_hosted_checkout_url("inv_demo123")
    url_short = build_hosted_checkout_url("inv_demo123", short=True)
    assert url_full == "https://checkout.paymos.io/invoice/inv_demo123"
    assert url_short == "https://pay.paymos.io/i/inv_demo123"
    assert validate_hosted_checkout_url(url_full, expected_invoice_id="inv_demo123") == url_full
    assert validate_hosted_checkout_url(url_short, expected_invoice_id="inv_demo123") == url_short

    # Binding mismatch rejected
    with pytest.raises(ValueError):
        validate_hosted_checkout_url(url_full, expected_invoice_id="inv_other999")
    # Off-origin / query / path traversal rejected
    fabricated_root_url = "https://" + "paymos.io" + "/i/inv_demo123"
    for bad in (
        fabricated_root_url,
        "https://checkout.paymos.io/invoice/inv_demo123?next=https://evil.test",
        "http://checkout.paymos.io/invoice/inv_demo123",
        "https://checkout.paymos.io/invoice/pk_live_leak",
    ):
        with pytest.raises(ValueError):
            validate_hosted_checkout_url(bad)

    assert validate_prefixed_invoice_id("inv_123") == "inv_123"
    assert validate_project_id("prj_123") == "prj_123"
    assert validate_withdrawal_id("wdr_123") == "wdr_123"
    assert validate_payment_channel_id("pc_123") == "pc_123"
    assert validate_payment_channel_deposit_id("pcd_123") == "pcd_123"

    for fn, bad_id in (
        (validate_prefixed_invoice_id, "prj_123"),
        (validate_project_id, "inv_123"),
        (validate_withdrawal_id, "inv_123"),
        (validate_payment_channel_id, "pcd_123"),
        (validate_payment_channel_deposit_id, "pc_123"),
    ):
        with pytest.raises(ValueError):
            fn(bad_id)


def test_signer_enforces_roles_sandbox_and_unsigned_time() -> None:
    # GET /v1/time must never be signed
    with pytest.raises(ValueError):
        sign_request("pk_test_1", "sk_test_1", 1700000000, "GET", "/v1/time")

    # Payment key cannot sign /v1/balances or /v1/withdrawals
    with pytest.raises(ValueError):
        sign_request("pk_test_1", "sk_test_1", 1700000000, "GET", "/v1/balances")

    # Payout key cannot sign /v1/invoices
    with pytest.raises(ValueError):
        sign_request("rk_test_1", "sk_test_1", 1700000000, "GET", "/v1/invoices")

    # Live key cannot sign /v1/sandbox/...
    with pytest.raises(ValueError):
        sign_request("pk_live_1", "sk_live_1", 1700000000, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment")

    # Payout key with sk_test_* signs /v1/balances cleanly
    signed = sign_request("rk_test_1", "sk_test_1", 1700000000, "GET", "/v1/balances")
    assert signed.headers["Authorization"].startswith("HMAC-SHA256 rk_test_1:")
    assert "sk_test_1" not in repr(signed)


def test_parse_retry_after_seconds_naive_pre_epoch_and_year_9999_safe() -> None:
    """HIGH-1 & LOW-4: Naive pre-epoch/year-9999 dates return None without OS errors; unused cap removed."""
    from trio_paymos import catalog
    from trio_paymos.signer import parse_retry_after_seconds

    assert not hasattr(catalog, "MAX_WEBHOOK_BODY_BYTES_UPPER_CAP")

    # Naive dates (no timezone / non-IMF-fixdate) must return None cleanly on all OSes (incl. Windows)
    assert parse_retry_after_seconds({"Retry-After": "Wed, 01 Jan 1969 00:00:00"}) is None
    assert parse_retry_after_seconds({"Retry-After": "Fri, 31 Dec 9999 23:59:59"}) is None
    assert parse_retry_after_seconds({"Retry-After": "not-a-valid-date"}) is None

    # Aware IMF-fixdate with explicit now computes exact bounded delta
    assert parse_retry_after_seconds(
        {"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"},
        now=1445412470.0,
    ) == pytest.approx(10.0)
    # Past IMF-fixdate clamps to 0.0
    assert parse_retry_after_seconds(
        {"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"},
        now=1445412500.0,
    ) == 0.0
    # Integer delta-seconds bounded by max_seconds
    assert parse_retry_after_seconds({"Retry-After": "12"}) == 12.0
    assert parse_retry_after_seconds({"Retry-After": "99999"}, max_seconds=60.0) == 60.0
