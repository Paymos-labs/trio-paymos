"""Live Trio TCP loopback HTTP server and httpx.MockTransport tests for ``PaymosTrioClient``."""

from __future__ import annotations

import functools
import gzip
import hashlib
import hmac
import json
from base64 import b64encode
from collections.abc import Callable
from typing import Any

import httpx
import pytest
import trio

from trio_paymos.client import (
    PaymosAuthError,
    PaymosConfigurationError,
    PaymosError,
    PaymosHttpError,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosTimeoutError,
    PaymosTrioClient,
    PaymosValidationError,
)


def _verify_hmac_headers(
    *,
    method: str,
    target: str,
    headers: dict[str, str],
    body: bytes,
    expected_api_key: str,
    expected_api_secret: str,
) -> bool:
    auth = headers.get("authorization", "")
    ts = headers.get("x-request-timestamp", "")
    if not auth.startswith(f"HMAC-SHA256 {expected_api_key}:") or not ts:
        return False
    provided_sig = auth.split(":", 1)[1]
    path, sep, qs = target.partition("?")
    query_str = f"?{qs}" if sep else ""
    body_hash = hashlib.sha256(body).hexdigest() if body else ""
    canonical = f"{ts}\n{method.upper()}\n{path}\n{query_str}\n{body_hash}"
    expected_sig = b64encode(
        hmac.new(expected_api_secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii")
    return hmac.compare_digest(provided_sig, expected_sig)


async def _serve_single_http_connection(
    stream: trio.SocketStream,
    handler: Callable[[str, str, dict[str, str], bytes], tuple[int, dict[str, str], bytes]],
) -> None:
    async with stream:
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = await stream.receive_some(4096)
            if not chunk:
                return
            buf.extend(chunk)
        head_bytes, _, rest = bytes(buf).partition(b"\r\n\r\n")
        head_lines = head_bytes.decode("latin-1").split("\r\n")
        method, target, _version = head_lines[0].split(" ", 2)
        headers: dict[str, str] = {}
        for line in head_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        content_length = int(headers.get("content-length", "0"))
        body_buf = bytearray(rest)
        while len(body_buf) < content_length:
            more = await stream.receive_some(4096)
            if not more:
                break
            body_buf.extend(more)
        body = bytes(body_buf[:content_length])

        status, resp_headers, resp_body = handler(method, target, headers, body)
        reason = {
            200: "OK",
            201: "Created",
            302: "Found",
            400: "Bad Request",
            401: "Unauthorized",
            404: "Not Found",
            429: "Too Many Requests",
            500: "Internal Server Error",
        }.get(status, "Status")
        out_headers = {"Connection": "close", "Content-Length": str(len(resp_body))}
        out_headers.update(resp_headers)
        header_blob = f"HTTP/1.1 {status} {reason}\r\n" + "".join(
            f"{k}: {v}\r\n" for k, v in out_headers.items()
        ) + "\r\n"
        await stream.send_all(header_blob.encode("latin-1") + resp_body)


@pytest.mark.trio
async def test_live_loopback_trio_tcp_server_full_wire_contract() -> None:
    """Exercise real TCP loopback HTTP over Trio verifying HMAC-SHA256 signing and all core endpoints."""
    pay_key = "pk_test_loopback1"
    payout_key = "rk_test_loopback1"
    secret = "sk_test_loopbacksecret1"
    recorded: list[tuple[str, str, dict[str, str], bytes]] = []

    def handle(method: str, target: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes]:
        recorded.append((method, target, headers, body))
        if target == "/v1/time":
            assert "authorization" not in headers
            return 200, {"Content-Type": "application/json"}, json.dumps({"server_time": 1700000123}).encode()

        if target == "/v1/balances":
            assert _verify_hmac_headers(
                method=method,
                target=target,
                headers=headers,
                body=body,
                expected_api_key=payout_key,
                expected_api_secret=secret,
            )
            payload = [{"currency": "USDT", "available": "125.50"}, {"currency": "XAUT", "available": "0.050000"}]
            return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode()

        assert _verify_hmac_headers(
            method=method,
            target=target,
            headers=headers,
            body=body,
            expected_api_key=pay_key,
            expected_api_secret=secret,
        )

        if method == "POST" and target == "/v1/invoices":
            req = json.loads(body.decode("utf-8"))
            assert req == {
                "project_id": "prj_demo1",
                "amount": "25.00",
                "currency": "USDT",
                "external_order_id": "ord-1",
                "network": "TRC20",
            }
            resp = {
                "invoice_id": "inv_live1",
                "project_id": "prj_demo1",
                "status": "awaiting_client",
                "is_final": False,
                "is_test": True,
                "payment_url": "https://checkout.paymos.io/invoice/inv_live1",
                "created_at": 1700000000,
                "updated_at": 1700000000,
            }
            return 201, {"Content-Type": "application/json"}, json.dumps(resp).encode()

        if method == "GET" and target == "/v1/invoices/inv_live1":
            resp = {
                "invoice_id": "inv_live1",
                "project_id": "prj_demo1",
                "status": "paid",
                "is_final": True,
                "is_test": True,
                "payment_url": "https://pay.paymos.io/i/inv_live1",
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(resp).encode()

        if method == "GET" and target.startswith("/v1/invoices?"):
            resp = {
                "items": [
                    {
                        "invoice_id": "inv_live1",
                        "project_id": "prj_demo1",
                        "status": "paid",
                        "is_final": True,
                        "is_test": True,
                    }
                ],
                "next_cursor": None,
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(resp).encode()

        if method == "POST" and target == "/v1/invoices/inv_live1/cancel":
            req = json.loads(body.decode("utf-8"))
            assert req == {"reason": "Customer requested"}
            resp = {
                "invoice_id": "inv_live1",
                "status": "cancelled",
                "is_final": True,
                "is_test": True,
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(resp).encode()

        if method == "POST" and target == "/v1/refunds":
            req = json.loads(body.decode("utf-8"))
            assert set(req.keys()) == {"invoice_id", "mode", "external_order_id"}
            resp = {
                "withdrawal_id": "wdr_ref1",
                "invoice_id": req["invoice_id"],
                "mode": req["mode"],
                "amount": "25.00",
                "currency": "USDT",
                "network": "TRC20",
                "status": "created",
                "is_test": True,
            }
            return 201, {"Content-Type": "application/json"}, json.dumps(resp).encode()

        if method == "POST" and target == "/v1/payment-channels":
            req = json.loads(body.decode("utf-8"))
            assert req == {"project_id": "prj_demo1", "external_id": "cust-42"}
            resp = {
                "id": "pc_demo1",
                "project_id": "prj_demo1",
                "external_id": "cust-42",
                "status": "active",
                "is_test": True,
                "networks": [{"network": "TRC20", "status": "active", "tokens": [{"symbol": "USDT"}]}],
            }
            return 201, {"Content-Type": "application/json"}, json.dumps(resp).encode()

        if method == "GET" and target.startswith("/v1/payment-channels"):
            resp = {
                "items": [
                    {
                        "id": "pc_demo1",
                        "project_id": "prj_demo1",
                        "external_id": "cust-42",
                        "status": "active",
                        "is_test": True,
                        "networks": [{"network": "TON", "status": "active", "tokens": [{"symbol": "USDT"}]}],
                    }
                ],
                "next_cursor": None,
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(resp).encode()

        return 404, {"Content-Type": "application/problem+json"}, json.dumps(
            {"type": "about:blank", "title": "Not Found", "status": 404, "detail": "Not found.", "code": "not_found"}
        ).encode()

    async with trio.open_nursery() as nursery:
        listeners = await nursery.start(
            functools.partial(
                trio.serve_tcp,
                functools.partial(_serve_single_http_connection, handler=handle),
                0,
                host="127.0.0.1",
            )
        )
        port = listeners[0].socket.getsockname()[1]
        base_url = f"http://127.0.0.1:{port}"

        async with PaymosTrioClient(
            pay_key,
            secret,
            base_url=base_url,
            allow_loopback_http=True,
            clock=lambda: 1700000000.0,
        ) as pay_client:
            assert pay_client.is_sandbox is True
            assert secret not in repr(pay_client)

            server_time = await pay_client.get_time()
            assert server_time["server_time"] == 1700000123

            inv = await pay_client.create_invoice(
                project_id="prj_demo1",
                amount="25.00",
                currency="USDT",
                network="TRC20",
                external_order_id="ord-1",
            )
            assert inv["invoice_id"] == "inv_live1"

            fetched = await pay_client.get_invoice("inv_live1")
            assert fetched["status"] == "paid"

            listed = await pay_client.list_invoices(
                project_id="prj_demo1",
                status=["paid", "paid_over"],
                created_from=1700000000,
                created_to=1700003600,
                limit=50,
            )
            assert len(listed["items"]) == 1

            cancelled = await pay_client.cancel_invoice("inv_live1", reason="Customer requested")
            assert cancelled["status"] == "cancelled"

            refund = await pay_client.create_refund(
                "inv_live1",
                mode="full",
                external_order_id="ref-1",
            )
            assert refund["withdrawal_id"] == "wdr_ref1"

            ch = await pay_client.create_payment_channel(project_id="prj_demo1", external_id="cust-42")
            assert ch["id"] == "pc_demo1"

            ch_list = await pay_client.list_payment_channels(project_id="prj_demo1")
            assert len(ch_list["items"]) == 1

        async with PaymosTrioClient(
            payout_key,
            secret,
            base_url=base_url,
            allow_loopback_http=True,
            clock=lambda: 1700000000.0,
        ) as payout_client:
            balances = await payout_client.get_balances()
            assert balances == [
                {"currency": "USDT", "available": "125.50"},
                {"currency": "XAUT", "available": "0.050000"},
            ]

        nursery.cancel_scope.cancel()


@pytest.mark.trio
async def test_role_and_sandbox_gating_blocks_before_http() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(handler)

    # pk_* rejected on get_balances() BEFORE making any HTTP request
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=transport) as pay_client:
        with pytest.raises(PaymosAuthError):
            await pay_client.get_balances()
        assert calls == 0

    # rk_* rejected on create_invoice() BEFORE making any HTTP request
    async with PaymosTrioClient("rk_test_1", "sk_test_1", transport=transport) as payout_client:
        with pytest.raises(PaymosAuthError):
            await payout_client.create_invoice(
                project_id="prj_1", amount="10.00", currency="USD", external_order_id="o-1"
            )
        assert calls == 0

    # pk_live_* rejected on /v1/sandbox/... BEFORE making any HTTP request
    async with PaymosTrioClient("pk_live_1", "sk_live_1", transport=transport) as live_client:
        with pytest.raises(PaymosAuthError):
            await live_client.simulate_invoice_payment("inv_1", stage="paid")
        assert calls == 0


@pytest.mark.trio
async def test_redirect_size_cap_gzip_bomb_is_test_and_checkout_binding() -> None:
    # 1. 3xx redirect rejected immediately with PaymosRedirectError (subclass of PaymosHttpError)
    redirect_transport = httpx.MockTransport(
        lambda req: httpx.Response(302, headers={"Location": "https://evil.example.com/steal"})
    )
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=redirect_transport) as client:
        with pytest.raises(PaymosRedirectError) as exc_info:
            await client.get_invoice("inv_1")
        assert isinstance(exc_info.value, PaymosHttpError)
        assert exc_info.value.status == 302

    # 2. > 1 MiB streaming response rejected with PaymosResponseTooLargeError
    oversized_body = b'{"a":"' + (b"x" * (1_048_576 + 128)) + b'"}'
    big_transport = httpx.MockTransport(
        lambda req: httpx.Response(200, content=oversized_body, headers={"Content-Type": "application/json"})
    )
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=big_transport) as client:
        with pytest.raises(PaymosResponseTooLargeError):
            await client.get_invoice("inv_1")

    # 3. Gzip decompression bomb rejected with PaymosResponseTooLargeError
    bomb_bytes = gzip.compress(b'{"a":"' + (b"z" * (2 * 1_048_576)) + b'"}')
    assert len(bomb_bytes) < 100_000
    bomb_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            content=bomb_bytes,
            headers={"Content-Encoding": "gzip", "Content-Type": "application/json"},
        )
    )
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=bomb_transport) as client:
        with pytest.raises(PaymosResponseTooLargeError):
            await client.get_invoice("inv_1")

    # 4. is_test mismatch rejected (client is pk_test_* sandbox, server returns is_test=False)
    mismatch_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            201,
            json={
                "invoice_id": "inv_1",
                "status": "awaiting_client",
                "is_final": False,
                "is_test": False,
                "payment_url": "https://checkout.paymos.io/invoice/inv_1",
            },
        )
    )
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=mismatch_transport) as client:
        with pytest.raises(PaymosError, match="is_test"):
            await client.create_invoice(
                project_id="prj_1", amount="10.00", currency="USD", external_order_id="o-1"
            )

    # 5. hosted_checkout_url bound to wrong invoice_id rejected
    bad_binding_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            201,
            json={
                "invoice_id": "inv_real1",
                "status": "awaiting_client",
                "is_final": False,
                "is_test": True,
                "hosted_checkout_url": "https://checkout.paymos.io/invoice/inv_different2",
            },
        )
    )
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=bad_binding_transport) as client:
        with pytest.raises(PaymosError, match="invoice_id"):
            await client.create_invoice(
                project_id="prj_1", amount="10.00", currency="USD", external_order_id="o-1"
            )


@pytest.mark.trio
async def test_near_sui_rejected_on_payment_channels_and_withdrawals() -> None:
    calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        # Simulate malformed upstream returning deposit-only NEAR on a payment channel
        return httpx.Response(
            201,
            json={
                "id": "pc_bad1",
                "project_id": "prj_1",
                "external_id": "cust-1",
                "status": "active",
                "is_test": True,
                "networks": [{"network": "NEAR", "status": "active", "tokens": []}],
            },
        )

    transport = httpx.MockTransport(handler)
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=transport) as pay_client:
        # NEAR/SUI rejected client-side on create_payment_channel & simulate_payment_channel_deposit
        for deposit_only in ("NEAR", "SUI"):
            with pytest.raises(PaymosValidationError, match="deposit-only"):
                await pay_client.create_payment_channel(
                    project_id="prj_1", external_id="cust-1", network=deposit_only
                )
            with pytest.raises(PaymosValidationError, match="deposit-only"):
                await pay_client.simulate_payment_channel_deposit(
                    "pc_1", amount="10.00", currency="USDT", network=deposit_only
                )
        assert calls == 0

        # Server response smuggling NEAR into Payment Channel networks is also rejected!
        with pytest.raises(PaymosError, match="NEAR"):
            await pay_client.create_payment_channel(project_id="prj_1", external_id="cust-1")

    async with PaymosTrioClient("rk_test_1", "sk_test_1", transport=transport) as payout_client:
        for deposit_only in ("NEAR", "SUI"):
            with pytest.raises(PaymosValidationError, match="deposit-only"):
                await payout_client.create_withdrawal(
                    destination_address="addr-1",
                    network=deposit_only,
                    currency="USDT",
                    amount="10.00",
                    external_order_id="w-1",
                )


@pytest.mark.trio
async def test_rfc9457_problem_redaction_and_trio_timeout_and_cancellation(
    autojump_clock: Any,
) -> None:
    secret = "sk_test_TOPSECRET999"

    # 1. RFC 9457 ProblemDetails error redacts echoed secret & preserves top-level code/field
    err_body = json.dumps(
        {
            "type": "https://paymos.io/docs/errors/codes#validation_failed",
            "title": "Bad Request",
            "status": 400,
            "detail": f"Upstream rejected request with {secret}",
            "code": "validation_failed",
            "errors": [{"code": "field_required", "field": "currency", "message": "Required."}],
        }
    )
    err_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            400,
            content=err_body.encode(),
            headers={"Content-Type": "application/problem+json", "X-Debug": f"leak={secret}"},
        )
    )
    async with PaymosTrioClient("pk_test_1", secret, transport=err_transport) as client:
        with pytest.raises(PaymosHttpError) as exc_info:
            await client.get_invoice("inv_1")
        err = exc_info.value
        assert err.status == 400
        assert err.code == "validation_failed"
        assert err.field is None
        assert secret not in str(err)
        assert secret not in repr(err)
        assert secret not in err.detail
        assert secret not in str(err.headers)

    # 2. Trio fail_after timeout raises PaymosTimeoutError cleanly with MockClock
    class _SlowTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            await trio.sleep(10.0)
            return httpx.Response(200, json={})

    async with PaymosTrioClient(
        "pk_test_1",
        "sk_test_1",
        transport=_SlowTransport(),
        timeout_seconds=1.5,
        max_retries=0,
    ) as slow_client:
        t0 = trio.current_time()
        with pytest.raises(PaymosTimeoutError):
            await slow_client.get_invoice("inv_slow1")
        assert trio.current_time() - t0 == pytest.approx(1.5, abs=0.05)

    # 3. Raw JSON float on GET /v1/balances rejected
    float_transport = httpx.MockTransport(
        lambda req: httpx.Response(200, content=b'[{"currency":"USDT","available":10.5}]')
    )
    async with PaymosTrioClient("rk_test_1", "sk_test_1", transport=float_transport) as payout_client:
        with pytest.raises(PaymosError, match="float"):
            await payout_client.get_balances()

    # 4. Injected client with follow_redirects=True rejected at construction
    bad_httpx = httpx.AsyncClient(follow_redirects=True, trust_env=False)
    try:
        with pytest.raises(PaymosConfigurationError):
            PaymosTrioClient("pk_test_1", "sk_test_1", client=bad_httpx)
    finally:
        await bad_httpx.aclose()


@pytest.mark.trio
async def test_round1_high3_financial_floats_is_test_and_deposit_only_responses() -> None:
    """HIGH-3: Reject raw IEEE-754 floats, is_test mismatches, and NEAR/SUI across all financial endpoints."""
    # 1. Raw JSON floats rejected across invoices, refunds, withdrawals, channels, deposits
    float_cases = [
        ("invoice", "pk_test_1", b'{"invoice_id":"inv_1","status":"paid","is_final":true,"is_test":true,"order":{"amount":10.5}}', lambda c: c.get_invoice("inv_1")),
        ("refund", "pk_test_1", b'{"withdrawal_id":"wdr_1","invoice_id":"inv_1","is_test":true,"amount":10.5}', lambda c: c.get_refund("wdr_1")),
        ("withdrawal", "rk_test_1", b'{"withdrawal_id":"wdr_1","is_test":true,"network":"TRC20","amount":10.5}', lambda c: c.get_withdrawal("wdr_1")),
        ("channel", "pk_test_1", b'{"id":"pc_1","is_test":true,"networks":[{"network":"TRC20","tokens":[{"symbol":"USDT","minimum_deposit":1.25}]}]}', lambda c: c.get_payment_channel("pc_1")),
        ("deposit", "pk_test_1", b'{"id":"pcd_1","is_test":true,"network":"TRC20","currency":"USDT","gross":10.5}', lambda c: c.get_payment_channel_deposit("pcd_1")),
    ]
    for label, key, raw_bytes, call_fn in float_cases:
        transport = httpx.MockTransport(lambda req, b=raw_bytes: httpx.Response(200, content=b))
        async with PaymosTrioClient(key, "sk_test_1", transport=transport) as client:
            with pytest.raises(PaymosError, match="float"):
                await call_fn(client)

    # 2. list_invoices & iter_invoices validate EVERY item (is_test, checkout binding, paid_late_at)
    for bad_item in (
        {"invoice_id": "inv_1", "status": "paid", "is_test": False},
        {
            "invoice_id": "inv_1",
            "status": "awaiting_client",
            "is_test": True,
            "payment_url": "https://checkout.paymos.io/invoice/inv_other",
        },
        {"invoice_id": "inv_1", "status": "paid", "is_test": True, "paid_late_at": 1700000100},
    ):
        t_list = httpx.MockTransport(
            lambda req, item=bad_item: httpx.Response(200, json={"items": [item], "next_cursor": None})
        )
        async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=t_list) as client:
            with pytest.raises(PaymosError):
                await client.list_invoices()
            with pytest.raises(PaymosError):
                async for _ in client.iter_invoices():
                    pass

    # 3. is_test mismatch rejected across refunds, withdrawals, payment-channel deposits
    mismatch_calls = [
        ("pk_test_1", {"withdrawal_id": "wdr_1", "invoice_id": "inv_1", "is_test": False}, lambda c: c.get_refund("wdr_1")),
        ("pk_test_1", {"items": [{"withdrawal_id": "wdr_1", "invoice_id": "inv_1", "is_test": False}], "next_cursor": None}, lambda c: c.list_refunds()),
        ("rk_test_1", {"withdrawal_id": "wdr_1", "is_test": False, "network": "TRC20"}, lambda c: c.create_withdrawal(destination_address="TAddr1", network="TRC20", currency="USDT", amount="10.00", external_order_id="w-1")),
        ("rk_test_1", {"withdrawal_id": "wdr_1", "is_test": False, "network": "TRC20"}, lambda c: c.get_withdrawal("wdr_1")),
        ("rk_test_1", {"items": [{"withdrawal_id": "wdr_1", "is_test": False, "network": "TRC20"}], "next_cursor": None}, lambda c: c.list_withdrawals()),
        ("rk_test_1", {"withdrawal_id": "wdr_1", "is_test": False, "network": "TRC20"}, lambda c: c.cancel_withdrawal("wdr_1", reason="Duplicate")),
        ("pk_test_1", {"id": "pcd_1", "is_test": False, "network": "TRC20", "currency": "USDT"}, lambda c: c.get_payment_channel_deposit("pcd_1")),
        ("pk_test_1", {"id": "pcd_1", "is_test": False, "network": "TRC20", "currency": "USDT"}, lambda c: c.simulate_payment_channel_deposit("pc_1", amount="10.00", currency="USDT", network="TRC20")),
    ]
    for key, body, call_fn in mismatch_calls:
        transport = httpx.MockTransport(lambda req, data=body: httpx.Response(200, json=data))
        async with PaymosTrioClient(key, "sk_test_1", transport=transport) as client:
            with pytest.raises(PaymosError, match="is_test"):
                await call_fn(client)

    # 4. Deposit-only networks (NEAR/SUI) rejected in withdrawal & deposit responses, plus bad channel token symbols
    for deposit_only in ("NEAR", "SUI"):
        t_wdr = httpx.MockTransport(
            lambda req, net=deposit_only: httpx.Response(
                200, json={"withdrawal_id": "wdr_1", "is_test": True, "network": net}
            )
        )
        async with PaymosTrioClient("rk_test_1", "sk_test_1", transport=t_wdr) as payout_client:
            with pytest.raises(PaymosError, match="deposit-only"):
                await payout_client.get_withdrawal("wdr_1")

        t_dep = httpx.MockTransport(
            lambda req, net=deposit_only: httpx.Response(
                200, json={"id": "pcd_1", "is_test": True, "network": net, "currency": "USDT"}
            )
        )
        async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=t_dep) as pay_client:
            with pytest.raises(PaymosError, match="deposit-only"):
                await pay_client.get_payment_channel_deposit("pcd_1")

    t_bad_tok = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={
                "id": "pc_1",
                "is_test": True,
                "networks": [{"network": "TRC20", "status": "active", "tokens": [{"symbol": "DOGE", "minimum_deposit": "1.00"}]}],
            },
        )
    )
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=t_bad_tok) as pay_client:
        with pytest.raises(PaymosError, match="asset symbol"):
            await pay_client.get_payment_channel("pc_1")


@pytest.mark.trio
async def test_round1_medium4_medium5_low1_low3_low4_and_wire_contracts(
    autojump_clock: Any,
) -> None:
    """Verify MEDIUM-4/5, LOW-1/3/4, HIGH-1 clock Retry-After, and real MerchantApi wire schemas."""
    from trio_paymos.catalog import MAX_UNIX_TIMESTAMP
    from trio_paymos.client import build_invoice_payload

    # Real MerchantApi wire contracts: products unit_amount="0"/"0.00" (up to 18dp <=39 chars),
    # description <= 2000 chars, external_order_id rejects wgt_
    inv_body = build_invoice_payload(
        project_id="prj_demo1",
        amount="25.00",
        currency="USD",
        external_order_id="ord-free-item-1",
        products=[
            {
                "title": "Free Bonus",
                "quantity": 1,
                "unit_amount": "0.00",
                "description": "d" * 2000,
            },
            {
                "title": "Precise Item",
                "quantity": 2,
                "unit_amount": "0." + ("0" * 17) + "1",
            },
        ],
    )
    assert inv_body["products"][0]["unit_amount"] == "0.00"
    assert len(inv_body["products"][0]["description"]) == 2000
    assert inv_body["products"][1]["unit_amount"] == "0." + ("0" * 17) + "1"

    with pytest.raises(PaymosValidationError, match="wgt_"):
        build_invoice_payload(
            project_id="prj_demo1",
            amount="10.00",
            currency="USD",
            external_order_id="wgt_reserved",
        )
    with pytest.raises(PaymosValidationError, match="2000"):
        build_invoice_payload(
            project_id="prj_demo1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-desc-long",
            products=[{"title": "T", "quantity": 1, "unit_amount": "0", "description": "x" * 2001}],
        )

    # MEDIUM-4: created_from/created_to upper bound & ordering on invoices and withdrawals
    dummy_transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"items": [], "next_cursor": None}))
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=dummy_transport) as pay_client:
        with pytest.raises(PaymosValidationError):
            await pay_client.list_invoices(created_from=MAX_UNIX_TIMESTAMP + 1)
        with pytest.raises(PaymosValidationError):
            await pay_client.list_invoices(created_to=MAX_UNIX_TIMESTAMP + 1)
        with pytest.raises(PaymosValidationError, match="created_from"):
            await pay_client.list_invoices(created_from=1700001000, created_to=1700000500)
        # Equal created_from == created_to rejected (strict created_from < created_to)
        with pytest.raises(PaymosValidationError, match="created_from"):
            await pay_client.list_invoices(created_from=1700000500, created_to=1700000500)
        assert (await pay_client.list_invoices(created_from=1700000500, created_to=1700000501))["items"] == []

        # Cancel reason validation (empty and > 500 UTF-16 code units rejected)
        with pytest.raises(PaymosValidationError):
            await pay_client.cancel_invoice("inv_1", reason="   ")
        with pytest.raises(PaymosValidationError):
            await pay_client.cancel_invoice("inv_1", reason="r" * 501)

        # MEDIUM-5: request(timeout_seconds=...) rejects non-numeric types with PaymosValidationError
        for bad_timeout in ("abc", {}, [], True, 0, -1.0, float("nan"), float("inf")):
            with pytest.raises(PaymosValidationError):
                await pay_client.request("GET", "/v1/time", timeout_seconds=bad_timeout)  # type: ignore[arg-type]

        # LOW-4: list_refunds validates RFC 3339 timestamps & order
        for bad_ts in ("not-a-date", "2026-01-01", "2026-02-30T00:00:00Z", "2026-01-01T00:00:00"):
            with pytest.raises(PaymosValidationError):
                await pay_client.list_refunds(created_from=bad_ts)
        with pytest.raises(PaymosValidationError):
            await pay_client.list_refunds(
                created_from="2026-05-02T00:00:00Z",
                created_to="2026-05-01T00:00:00Z",
            )
        ok_ref_list = await pay_client.list_refunds(
            created_from="2026-05-01T00:00:00Z",
            created_to="2026-05-02T00:00:00+02:00",
        )
        assert ok_ref_list["items"] == []

    async with PaymosTrioClient("rk_test_1", "sk_test_1", transport=dummy_transport) as payout_client:
        with pytest.raises(PaymosValidationError):
            await payout_client.list_withdrawals(created_from=MAX_UNIX_TIMESTAMP + 1)
        with pytest.raises(PaymosValidationError):
            await payout_client.list_withdrawals(created_to=MAX_UNIX_TIMESTAMP + 1)
        with pytest.raises(PaymosValidationError, match="created_from"):
            await payout_client.list_withdrawals(created_from=1700001000, created_to=1700000500)

    # LOW-1: PaymosRedirectError redacts client's self._secrets echoed in Location header
    custom_secret = "sk_test_REDIRSECRET77"
    redir_t = httpx.MockTransport(
        lambda req: httpx.Response(302, headers={"Location": f"https://evil.test/?tok={custom_secret}"})
    )
    async with PaymosTrioClient("pk_test_1", custom_secret, transport=redir_t) as client:
        with pytest.raises(PaymosRedirectError) as exc_info:
            await client.get_invoice("inv_1")
        assert custom_secret not in str(exc_info.value.headers)
        assert custom_secret not in str(exc_info.value)

    # HIGH-1: Client retry uses self._clock() for IMF-fixdate Retry-After
    attempts = 0

    def ra_handler(req: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(
                429,
                headers={"Retry-After": "Wed, 21 Oct 2015 07:28:05 GMT"},
                json={"status": 429, "title": "Too Many Requests", "detail": "Wait.", "code": "rate_limit"},
            )
        return httpx.Response(200, json={"server_time": 1700000000})

    async with PaymosTrioClient(
        "pk_test_1",
        "sk_test_1",
        transport=httpx.MockTransport(ra_handler),
        max_retries=1,
        clock=lambda: 1445412480.0,  # 5 seconds before 07:28:05 GMT
    ) as ra_client:
        t0 = trio.current_time()
        res = await ra_client.get_time()
        elapsed = trio.current_time() - t0
        assert res["server_time"] == 1700000000
        assert attempts == 2
        assert elapsed == pytest.approx(5.0, abs=0.05)

    # LOW-3: Remaining 3 contract.json resources routes (happy path + key/env gating)
    def low3_handler(req: httpx.Request) -> httpx.Response:
        if req.method == "GET" and req.url.path == "/v1/payment-channel-deposits":
            return httpx.Response(
                200,
                json={
                    "items": [{"id": "pcd_1", "is_test": True, "network": "TON", "currency": "USDT", "gross": "10.00"}],
                    "next_cursor": "cur_next_1",
                },
            )
        if req.method == "POST" and req.url.path == "/v1/sandbox/withdrawals/wdr_1/simulate-completion":
            assert req.content == b""
            return httpx.Response(
                200,
                json={"withdrawal_id": "wdr_1", "status": "completed", "is_final": True, "is_test": True, "network": "TRC20"},
            )
        if req.method == "POST" and req.url.path == "/v1/sandbox/refunds/wdr_ref1/simulate":
            assert json.loads(req.content.decode()) == {"status": "completed"}
            return httpx.Response(
                200,
                json={"withdrawal_id": "wdr_ref1", "invoice_id": "inv_1", "status": "completed", "is_final": True, "is_test": True, "network": "TRC20"},
            )
        return httpx.Response(404, json={"status": 404, "title": "Not Found", "detail": "Not found."})

    low3_t = httpx.MockTransport(low3_handler)
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=low3_t) as pay_sandbox:
        feed = await pay_sandbox.list_payment_channel_deposits(
            project_id="prj_1",
            payment_channel_id="pc_1",
            confirmed_from=1700000000,
            limit=20,
        )
        assert len(feed["items"]) == 1
        assert feed["next_cursor"] == "cur_next_1"

        sim_ref = await pay_sandbox.simulate_refund("wdr_ref1", status="completed")
        assert sim_ref["status"] == "completed"

        with pytest.raises(PaymosValidationError):
            await pay_sandbox.simulate_refund("wdr_ref1", status="pending")
        with pytest.raises(PaymosAuthError):
            await pay_sandbox.simulate_withdrawal_completion("wdr_1")

    async with PaymosTrioClient("rk_test_1", "sk_test_1", transport=low3_t) as payout_sandbox:
        sim_wdr = await payout_sandbox.simulate_withdrawal_completion("wdr_1")
        assert sim_wdr["status"] == "completed"

        with pytest.raises(PaymosAuthError):
            await payout_sandbox.list_payment_channel_deposits()
        with pytest.raises(PaymosAuthError):
            await payout_sandbox.simulate_refund("wdr_ref1", status="completed")

    async with PaymosTrioClient("pk_live_1", "sk_live_1", transport=low3_t) as pay_live:
        with pytest.raises(PaymosAuthError):
            await pay_live.simulate_refund("wdr_ref1", status="completed")

    async with PaymosTrioClient("rk_live_1", "sk_live_1", transport=low3_t) as payout_live:
        with pytest.raises(PaymosAuthError):
            await payout_live.simulate_withdrawal_completion("wdr_1")


@pytest.mark.trio
async def test_round2_critical1_payment_channel_and_deposit_fee_percent_wire_contract() -> None:
    """All 8 Payment Channel & Deposit endpoints accept numeric applied_fee_percent while rejecting money floats."""
    from decimal import Decimal

    channel_wire = {
        "id": "pc_wire_1",
        "project_id": "prj_demo1",
        "external_id": "cust-wire-1",
        "status": "active",
        "is_test": True,
        "applied_fee_percent": 1.0,
        "customer_fee_percent": 0.75,
        "networks": [
            {
                "network": "TRC20",
                "status": "active",
                "address": "TTestAddr1234567890",
                "tokens": [{"symbol": "USDT", "minimum_deposit": "1.00"}],
            }
        ],
    }
    deposit_wire = {
        "id": "pcd_wire_1",
        "payment_channel_id": "pc_wire_1",
        "is_test": True,
        "network": "TRC20",
        "currency": "USDT",
        "status": "confirmed",
        "applied_fee_percent": 0.5,
        "gross": "10.123456",
        "fee": "0.050617",
        "net": "10.072839",
    }

    def wire_handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if req.method == "GET" and path == "/v1/payment-channels":
            return httpx.Response(200, json={"items": [channel_wire], "next_cursor": None})
        if req.method == "POST" and path == "/v1/payment-channels":
            return httpx.Response(201, json=channel_wire)
        if req.method == "GET" and path == "/v1/payment-channels/pc_wire_1":
            return httpx.Response(200, json=channel_wire)
        if req.method == "POST" and path == "/v1/payment-channels/pc_wire_1/block":
            return httpx.Response(200, json={**channel_wire, "status": "blocked", "applied_fee_percent": 0.5})
        if req.method == "POST" and path == "/v1/payment-channels/pc_wire_1/unblock":
            return httpx.Response(200, json={**channel_wire, "status": "active", "applied_fee_percent": 1.0})
        if req.method == "GET" and path == "/v1/payment-channel-deposits":
            return httpx.Response(200, json={"items": [deposit_wire], "next_cursor": None})
        if req.method == "GET" and path == "/v1/payment-channel-deposits/pcd_wire_1":
            return httpx.Response(200, json=deposit_wire)
        if req.method == "POST" and path == "/v1/sandbox/payment-channels/pc_wire_1/simulate-deposit":
            body = json.loads(req.content.decode())
            return httpx.Response(200, json={**deposit_wire, "gross": body["amount"]})
        return httpx.Response(404, json={"status": 404, "title": "Not Found", "detail": "Not found."})

    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=httpx.MockTransport(wire_handler)) as client:
        listed = await client.list_payment_channels(project_id="prj_demo1")
        assert listed["items"][0]["applied_fee_percent"] == 1.0
        created = await client.create_payment_channel(project_id="prj_demo1", external_id="cust-wire-1")
        assert created["applied_fee_percent"] == 1.0
        fetched = await client.get_payment_channel("pc_wire_1")
        assert fetched["customer_fee_percent"] == 0.75
        blocked = await client.block_payment_channel("pc_wire_1")
        assert blocked["applied_fee_percent"] == 0.5
        unblocked = await client.unblock_payment_channel("pc_wire_1")
        assert unblocked["applied_fee_percent"] == 1.0
        dep_list = await client.list_payment_channel_deposits(payment_channel_id="pc_wire_1")
        assert dep_list["items"][0]["applied_fee_percent"] == 0.5
        dep = await client.get_payment_channel_deposit("pcd_wire_1")
        assert dep["gross"] == "10.123456"
        # MEDIUM-2: on-chain crypto precision up to 18 decimal places succeeds on simulate_payment_channel_deposit
        sim1 = await client.simulate_payment_channel_deposit(
            "pc_wire_1", amount="10.123456", currency="USDT", network="TRC20", stage="confirmed"
        )
        assert sim1["gross"] == "10.123456"
        sim2 = await client.simulate_payment_channel_deposit(
            "pc_wire_1",
            amount=Decimal("1." + ("0" * 17) + "1"),
            currency="USDT",
            network="ERC20",
        )
        assert sim2["gross"] == "1." + ("0" * 17) + "1"
        for bad_amt in (10.5, True, "0", "-1", "1." + ("0" * 18) + "1"):
            with pytest.raises(PaymosValidationError):
                await client.simulate_payment_channel_deposit(
                    "pc_wire_1", amount=bad_amt, currency="USDT", network="TRC20"  # type: ignore[arg-type]
                )

    # Disallowed floats on money fields or out-of-range fee percentages MUST still fail closed
    for bad_payload in (
        {**deposit_wire, "gross": 10.5},
        {**deposit_wire, "fee": 0.05},
        {**deposit_wire, "net": 10.0},
        {**deposit_wire, "applied_fee_percent": -0.5},
        {**deposit_wire, "applied_fee_percent": 100.5},
        {**deposit_wire, "applied_fee_percent": True},
        {**deposit_wire, "extra_float": 1.25},
    ):
        t_bad = httpx.MockTransport(lambda req, p=bad_payload: httpx.Response(200, json=p))
        async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=t_bad) as client:
            with pytest.raises(PaymosError):
                await client.get_payment_channel_deposit("pcd_wire_1")

    for bad_ch in (
        {
            **channel_wire,
            "networks": [
                {
                    "network": "TRC20",
                    "status": "active",
                    "tokens": [{"symbol": "USDT", "minimum_deposit": 1.0}],
                }
            ],
        },
        {**channel_wire, "applied_fee_percent": 150.0},
        {"items": [channel_wire], "unexpected_float": 3.14},
    ):
        t_bad_ch = httpx.MockTransport(lambda req, p=bad_ch: httpx.Response(200, json=p))
        async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=t_bad_ch) as client:
            with pytest.raises(PaymosError):
                if "items" in bad_ch:
                    await client.list_payment_channels()
                else:
                    await client.get_payment_channel("pc_wire_1")


@pytest.mark.trio
async def test_round2_medium3_and_low1_strict_timestamps_and_duplicate_statuses() -> None:
    """Verify strict created_from < created_to, 253_402_300_799 Unix cap, and duplicate status rejection."""
    max_list_ts = 253_402_300_799
    dummy_t = httpx.MockTransport(lambda req: httpx.Response(200, json={"items": [], "next_cursor": None}))

    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=dummy_t) as pay_client:
        # Upper bound 9999-12-31T23:59:59Z accepted, +1 rejected
        assert (await pay_client.list_invoices(created_from=0, created_to=max_list_ts))["items"] == []
        assert (await pay_client.list_payment_channel_deposits(confirmed_from=max_list_ts))["items"] == []
        with pytest.raises(PaymosValidationError):
            await pay_client.list_invoices(created_from=max_list_ts + 1)
        with pytest.raises(PaymosValidationError):
            await pay_client.list_invoices(created_to=max_list_ts + 1)
        with pytest.raises(PaymosValidationError):
            await pay_client.list_payment_channel_deposits(confirmed_from=max_list_ts + 1)

        # Equal RFC 3339 timestamps (even with different TZ notation) rejected on list_refunds
        with pytest.raises(PaymosValidationError, match="created_from"):
            await pay_client.list_refunds(
                created_from="2026-05-01T12:00:00Z",
                created_to="2026-05-01T14:00:00+02:00",
            )

        # LOW-1: duplicate status values rejected, distinct sequences accepted
        assert (await pay_client.list_invoices(status=["paid", "expired"]))["items"] == []
        with pytest.raises(PaymosValidationError, match="Duplicate"):
            await pay_client.list_invoices(status=["paid", "paid"])
        assert (await pay_client.list_payment_channels(status=["active", "blocked"]))["items"] == []
        with pytest.raises(PaymosValidationError, match="Duplicate"):
            await pay_client.list_payment_channels(status=["active", "active"])
        assert (await pay_client.list_refunds(status=["completed", "failed"]))["items"] == []
        with pytest.raises(PaymosValidationError, match="Duplicate"):
            await pay_client.list_refunds(status=["completed", "completed"])

    async with PaymosTrioClient("rk_test_1", "sk_test_1", transport=dummy_t) as payout_client:
        assert (await payout_client.list_withdrawals(created_from=0, created_to=max_list_ts))["items"] == []
        with pytest.raises(PaymosValidationError):
            await payout_client.list_withdrawals(created_from=max_list_ts + 1)
        with pytest.raises(PaymosValidationError):
            await payout_client.list_withdrawals(created_to=max_list_ts + 1)
        with pytest.raises(PaymosValidationError, match="created_from"):
            await payout_client.list_withdrawals(created_from=1700000500, created_to=1700000500)
        assert (await payout_client.list_withdrawals(status=["created", "completed"]))["items"] == []
        with pytest.raises(PaymosValidationError, match="Duplicate"):
            await payout_client.list_withdrawals(status=["created", "created"])
