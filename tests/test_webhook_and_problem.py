"""Webhook dual-secret verification, 7-step HTTP framing, invoice.paid_late, and RFC 9457 ProblemDetails tests."""

from __future__ import annotations

import json

import pytest

from trio_paymos.problem import (
    FieldError,
    build_problem_details,
    parse_problem_details,
    parse_problem_details_or_fallback,
    problem_response_headers,
)
from trio_paymos.webhook import (
    _DUMMY_TIMING_KEY,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookUnsupportedMediaTypeError,
    WebhookVerificationError,
    build_webhook_signature_header,
    parse_webhook_event,
    strict_json_loads,
    verify_http_webhook_request,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
    webhook_error_to_problem,
)


def _sample_event_bytes(
    *,
    event_type: str = "invoice.paid",
    data: dict[str, object] | None = None,
) -> bytes:
    payload = {
        "event_id": "evt_trio_1",
        "event_type": event_type,
        "version": 1,
        "occurred_at": 1700000000,
        "data": data if data is not None else {"invoice_id": "inv_1", "status": "paid", "is_test": True},
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def test_dummy_pad_has_zero_whsec_prefix() -> None:
    assert _DUMMY_TIMING_KEY == b"paymos-trio-constant-work-pad000"
    assert not _DUMMY_TIMING_KEY.startswith(b"whsec_")


def test_dual_secret_rotation_and_primary_required_fail_closed() -> None:
    raw = _sample_event_bytes()
    primary = "whsec_primary_key_1"
    secondary = "whsec_secondary_key_2"
    ts = 1700000000

    # Signed with secondary secret -> verifies cleanly when BOTH primary & secondary are configured
    hdr_secondary = build_webhook_signature_header(secondary, ts, raw)
    res = verify_webhook_signature(
        raw,
        hdr_secondary,
        primary,
        secondary_webhook_secret=secondary,
        now_seconds=ts,
    )
    assert res.valid is True
    assert res.matched_secret_slot == "secondary"

    # Primary missing/invalid -> fails closed 401 EVEN IF secondary is valid!
    res_missing = verify_webhook_signature_detailed(
        raw,
        hdr_secondary,
        "",
        secondary_webhook_secret=secondary,
        now_seconds=ts,
    )
    assert res_missing.valid is False
    assert res_missing.reason == "invalid_signature"

    # Replay tolerance boundaries: 0..86400 allowed; -1 and 86401 rejected
    hdr_primary = build_webhook_signature_header(primary, ts, raw)
    assert verify_webhook_signature(raw, hdr_primary, primary, tolerance_seconds=0, now_seconds=ts).valid
    assert verify_webhook_signature(raw, hdr_primary, primary, tolerance_seconds=86400, now_seconds=ts + 86400).valid
    with pytest.raises(WebhookVerificationError):
        verify_webhook_signature(raw, hdr_primary, primary, tolerance_seconds=0, now_seconds=ts + 1)
    with pytest.raises(ValueError):
        verify_webhook_signature(raw, hdr_primary, primary, tolerance_seconds=-1, now_seconds=ts)
    with pytest.raises(ValueError):
        verify_webhook_signature(raw, hdr_primary, primary, tolerance_seconds=86401, now_seconds=ts)


def test_http_webhook_7_step_framing_precedence() -> None:
    raw = _sample_event_bytes()
    secret = "whsec_framing_key"
    ts = 1700000000
    sig = build_webhook_signature_header(secret, ts, raw)

    # 1. 405 Method Not Allowed takes precedence over everything else (even >1 MiB + bad CT)
    with pytest.raises(WebhookMethodNotAllowedError) as exc405:
        verify_http_webhook_request(
            method="GET",
            headers={"Content-Encoding": "gzip", "Content-Type": "text/plain"},
            raw_body=b"x" * (1_048_576 + 10),
            webhook_secret=secret,
            now_seconds=ts,
        )
    assert webhook_error_to_problem(exc405.value).status == 405

    # _method query override -> 405
    with pytest.raises(WebhookMethodNotAllowedError):
        verify_http_webhook_request(
            method="POST",
            headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
            raw_body=raw,
            query_string="?_method=DELETE",
            webhook_secret=secret,
            now_seconds=ts,
        )

    # 2. 413 Payload Too Large before 415 Content-Encoding
    with pytest.raises(WebhookPayloadTooLargeError) as exc413:
        verify_http_webhook_request(
            method="POST",
            headers={"Content-Encoding": "gzip", "Content-Type": "text/plain"},
            raw_body=b"a" * 2048,
            webhook_secret=secret,
            max_body_bytes=1024,
            now_seconds=ts,
        )
    assert webhook_error_to_problem(exc413.value).status == 413

    # 3. 415 Content-Encoding before 400 header conflict
    with pytest.raises(WebhookUnsupportedMediaTypeError) as exc415_ce:
        verify_http_webhook_request(
            method="POST",
            headers=[
                ("Content-Encoding", "gzip"),
                ("Transfer-Encoding", "chunked"),
                ("Content-Length", str(len(raw))),
            ],
            raw_body=raw,
            webhook_secret=secret,
            now_seconds=ts,
        )
    assert webhook_error_to_problem(exc415_ce.value).status == 415

    # 4. 400 CL+TE conflict & forbidden alias header before 415 Content-Type
    alias_hdr = "-".join(("X", "Paymos", "Signature"))
    with pytest.raises(WebhookHeaderError) as exc400_alias:
        verify_http_webhook_request(
            method="POST",
            headers={"Content-Type": "text/plain", alias_hdr: sig},
            raw_body=raw,
            webhook_secret=secret,
            now_seconds=ts,
        )
    assert webhook_error_to_problem(exc400_alias.value).code == "unsupported_signature_header"

    # 5. 415 Content-Type before 401 missing signature
    with pytest.raises(WebhookUnsupportedMediaTypeError):
        verify_http_webhook_request(
            method="POST",
            headers={"Content-Type": "text/plain"},
            raw_body=raw,
            webhook_secret=secret,
            now_seconds=ts,
        )

    # 6. 401 missing/bad signature before 400 JSON parse
    with pytest.raises(WebhookVerificationError) as exc401:
        verify_http_webhook_request(
            method="POST",
            headers={"Content-Type": "application/json"},
            raw_body=b"not-json{{{",
            webhook_secret=secret,
            now_seconds=ts,
        )
    assert webhook_error_to_problem(exc401.value).status == 401

    # 7. 400 invalid JSON AFTER valid signature
    bad_json = b'{"event_id":"e1","event_id":"e2"}'
    bad_sig = build_webhook_signature_header(secret, ts, bad_json)
    with pytest.raises(WebhookPayloadError) as exc400_json:
        verify_http_webhook_request(
            method="POST",
            headers={"Content-Type": "application/json; charset=utf-8", "X-Webhook-Signature": bad_sig},
            raw_body=bad_json,
            webhook_secret=secret,
            now_seconds=ts,
        )
    assert webhook_error_to_problem(exc400_json.value).status == 400

    # Happy path
    event, ver = verify_http_webhook_request(
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Content-Length": str(len(raw)),
            "X-Webhook-Signature": sig,
        },
        raw_body=raw,
        webhook_secret=secret,
        now_seconds=ts,
        require_known_event_type=True,
    )
    assert ver.valid is True
    assert event.event_id == "evt_trio_1"


def test_invoice_paid_late_invariant_preserved() -> None:
    secret = "whsec_late_key"
    ts = 1700000000

    # Valid paid_late keeps expired or underpaid with paid_late_at set
    for terminal_status in ("expired", "underpaid"):
        raw_ok = _sample_event_bytes(
            event_type="invoice.paid_late",
            data={
                "invoice_id": "inv_late1",
                "status": terminal_status,
                "is_final": True,
                "is_test": True,
                "paid_late_at": 1700000500,
            },
        )
        sig_ok = build_webhook_signature_header(secret, ts, raw_ok)
        event, _ = parse_webhook_event(raw_ok, sig_ok, secret, now_seconds=ts, require_known_event_type=True)
        assert event.is_paid_late is True
        assert event.data["status"] == terminal_status
        assert event.data["paid_late_at"] == 1700000500

    # Invalid paid_late with status="paid" MUST be rejected!
    raw_bad = _sample_event_bytes(
        event_type="invoice.paid_late",
        data={"invoice_id": "inv_late2", "status": "paid", "paid_late_at": 1700000500},
    )
    sig_bad = build_webhook_signature_header(secret, ts, raw_bad)
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(raw_bad, sig_bad, secret, now_seconds=ts)

    # LOW-4: Non-'invoice.paid_late' events MUST reject contradictory non-null paid_late_at
    for non_late_event, bad_data in (
        ("invoice.paid", {"invoice_id": "inv_1", "status": "paid", "paid_late_at": 1700000500}),
        ("invoice.expired", {"invoice_id": "inv_2", "status": "expired", "paid_late_at": 1700000500}),
        ("withdrawal.completed", {"withdrawal_id": "wdr_1", "status": "completed", "paid_late_at": 1700000500}),
    ):
        raw_contra = _sample_event_bytes(event_type=non_late_event, data=bad_data)
        sig_contra = build_webhook_signature_header(secret, ts, raw_contra)
        with pytest.raises(WebhookPayloadError, match="paid_late_at"):
            parse_webhook_event(raw_contra, sig_contra, secret, now_seconds=ts)

    # Explicit null paid_late_at on normal invoice.paid remains valid
    raw_null_late = _sample_event_bytes(
        event_type="invoice.paid",
        data={"invoice_id": "inv_3", "status": "paid", "paid_late_at": None},
    )
    sig_null_late = build_webhook_signature_header(secret, ts, raw_null_late)
    ev_null, _ = parse_webhook_event(raw_null_late, sig_null_late, secret, now_seconds=ts)
    assert ev_null.event_type == "invoice.paid"


def test_strict_rfc8259_json_and_problem_details_redaction() -> None:
    for bad_json in (
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'\xef\xbb\xbf{"a":1}',
        b'{"a":1,"a":2}',
        b'{"a":9e308}',
        b'{"a":"\\ud800"}',
        (b"{" * 33) + b'"a":1' + (b"}" * 33),
    ):
        with pytest.raises(WebhookPayloadError):
            strict_json_loads(bad_json)

    # RFC 9457 security headers + redaction + authoritative top-level code/field
    secret = "sk_test_ECHOEDSECRET99"
    raw_problem = json.dumps(
        {
            "type": "https://paymos.io/docs/errors/codes#validation_failed",
            "title": "Bad Request",
            "status": 400,
            "detail": f"Invalid field with secret {secret}",
            "code": "validation_failed",
            "errors": [{"code": "field_required", "field": "currency", "message": "Required."}],
        }
    )
    parsed = parse_problem_details(raw_problem, expected_status=400, secrets=(secret,))
    assert parsed is not None
    assert parsed.code == "validation_failed"
    assert parsed.field is None
    assert secret not in parsed.detail
    assert secret not in repr(parsed)

    headers = problem_response_headers({"Content-Type": "text/html", "X-Request-Id": "req-1"})
    assert headers["Content-Type"] == "application/problem+json; charset=utf-8"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"
    assert headers["X-Request-Id"] == "req-1"

    fb = parse_problem_details_or_fallback(502, "<html>raw upstream secret sk_test_RAWLEAK99</html>")
    assert fb.status == 502
    assert "RAWLEAK99" not in fb.detail
    assert "<html>" not in fb.detail

    built = build_problem_details(
        400,
        "validation_failed",
        "Validation failed.",
        errors=(FieldError(code="field_required", field="amount", message="Required."),),
    )
    assert built.type == "https://paymos.io/docs/errors/codes#validation_failed"
