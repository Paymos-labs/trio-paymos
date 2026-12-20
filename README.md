# trio-paymos

Idiomatic Python 3.10+ **Trio structured-concurrency** async client, invoice settlement watcher, and webhook verifier for the [Paymos](https://paymos.io/) Merchant API v1.

Built directly on [Trio](https://trio.readthedocs.io/) (`trio.open_nursery()`, `trio.CapacityLimiter`, `trio.open_memory_channel()`, `trio.fail_after()`, `trio.move_on_after()`) and `httpx.AsyncClient`, with zero-network-dependency `catalog`, `signer`, `webhook`, `problem`, and strictly O(N) fail-closed `redactor` modules.

## Features

- **`PaymosTrioClient`**: Async context manager (`async with PaymosTrioClient(...) as client:`) locked to `https://api.paymos.io` for both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`), with strict `bool` canonical loopback opt-in (`http://127.0.0.1[:port]`, `http://localhost[:port]`, `http://[::1][:port]`) for local tests.
- **Trio-native structured concurrency**: `trio.fail_after` deadlines, `trio.sleep` retry/backoff respecting `Retry-After` on HTTP `429`/`503`, clean `trio.Cancelled` propagation, and full compatibility with `trio.testing.MockClock` / `autojump_clock`.
- **Invoice settlement watchers**:
  - `watch_invoice(...)`: Trio async generator yielding strictly monotonic `InvoiceSnapshot` transitions until terminal state (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`), preserving `invoice.paid_late` semantics (`expired` or `underpaid` with `paid_late_at` set).
  - `watch_invoices_concurrent(...)` & `start_invoice_watcher(...)`: Concurrent multi-invoice settlement monitoring using `trio.open_nursery()`, `trio.CapacityLimiter`, and `trio.open_memory_channel()`.
- **Fail-closed security defaults**:
  - `follow_redirects=False` (any HTTP 3xx raises `PaymosRedirectError` / `PaymosHttpError` before reading body bytes).
  - Streaming `<= 1 MiB` response byte limit and bounded `zlib` decompression (defeating decompression bombs).
  - Strict RFC 8259 JSON parsing rejecting `NaN`, `Infinity`, BOM, duplicate keys, lone surrogates, depth > 32, and raw JSON floats across all financial API responses.
  - Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`) bound to the returned `invoice_id`, plus `is_test == client.is_sandbox` verification.
  - Constant-time dual-secret `X-Webhook-Signature` verification (`webhook_secret` + `secondary_webhook_secret`, `0..86400s` replay tolerance) and 7-step HTTP webhook framing (`405 -> 413 -> 415 CE -> 400 -> 415 CT -> 401 -> 400`).
  - RFC 9457 `ProblemDetails` parsing keeping top-level `code` and `field` authoritative, with O(N) secret redaction across errors and logs.
- **Paymos canonical domain model**:
  - Custodial crypto payment processing with 1.0% standard incoming processing fee (down to 0.3% on request for high-volume merchants) and zero Paymos withdrawal commission (disclosed subsidised network fee only).
  - 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 decimals) strictly separate from gold-backed `XAUT` (6 decimals), plus 45 ISO 4217 fiat invoicing currencies (`0`/`2`/`3` decimals).
  - 13 mainnet deposit networks vs 11 withdrawal and Payment Channel networks (`NEAR` and `SUI` are deposit-only).
  - Server-calculated refunds (`POST /v1/refunds` sends `{ invoice_id, mode, external_order_id }` only).
  - Pinned against all 20/20 `contract.json` conformance vectors.

## Installation

```bash
pip install trio-paymos
```

## Quick Start

### Creating an Invoice & Watching Concurrent Settlements with a Trio Nursery

```python
import os
import trio
from trio_paymos import (
    InvoiceSnapshot,
    PaymosTrioClient,
    start_invoice_watcher,
)


async def main() -> None:
    api_key = os.environ["PAYMOS_API_KEY"]        # pk_live_* or pk_test_*
    api_secret = os.environ["PAYMOS_API_SECRET"]  # sk_live_* or sk_test_*
    project_id = os.environ["PAYMOS_PROJECT_ID"]  # prj_*

    async with PaymosTrioClient(api_key, api_secret) as client:
        inv1 = await client.create_invoice(
            project_id=project_id,
            amount="49.90",
            currency="USD",
            external_order_id="order-1001",
        )
        inv2 = await client.create_invoice(
            project_id=project_id,
            amount="25.00",
            currency="USDT",
            network="TRC20",
            external_order_id="order-1002",
        )

        async with trio.open_nursery() as nursery:
            receive_channel = start_invoice_watcher(
                nursery,
                client,
                [inv1["invoice_id"], inv2["invoice_id"]],
                max_concurrency=4,
                poll_interval=2.0,
                timeout=300.0,
            )

            async with receive_channel:
                async for snap in receive_channel:
                    assert isinstance(snap, InvoiceSnapshot)
                    print(snap.invoice_id, snap.status.value, "final=", snap.is_final)


if __name__ == "__main__":
    trio.run(main)
```

### Verifying Paymos Webhooks (Constant-Time Dual Secret)

```python
from trio_paymos import verify_http_webhook_request, webhook_error_to_problem, WebhookError

try:
    event, verification = verify_http_webhook_request(
        method="POST",
        headers=request_headers,
        raw_body=raw_body_bytes,
        webhook_secret=os.environ["PAYMOS_WEBHOOK_SECRET"],
        secondary_webhook_secret=os.environ.get("PAYMOS_PREVIOUS_WEBHOOK_SECRET"),
    )
except WebhookError as exc:
    problem = webhook_error_to_problem(exc)
    body_json, status_code, response_headers = problem.to_http_response()
```

### Server-Calculated Refunds & Payout Balances

```python
# Refunds use Payment keys (pk_*) — amount/currency/address are server-calculated
refund = await payment_client.create_refund(
    invoice_id="inv_74BPZFhr9qy9Uz2fbRkdJX",
    mode="full",
    external_order_id="refund-order-1001",
)

# Balances and withdrawals use Payout keys (rk_*) paired with sk_* secrets
async with PaymosTrioClient(payout_api_key, payout_api_secret) as payout_client:
    balances = await payout_client.get_balances()
```

## Documentation & Resources

- [Paymos](https://paymos.io/)
- [API Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Testing & Sandbox](https://paymos.io/docs/testing)
- [Error Codes](https://paymos.io/docs/errors/codes)

## License

MIT — see [LICENSE](LICENSE).
