"""Trio structured-concurrency settlement watcher tests using ``trio.testing.MockClock`` (``autojump_clock``)."""

from __future__ import annotations

import functools
from typing import Any

import httpx
import pytest
import trio

from trio_paymos.catalog import InvoiceStatus
from trio_paymos.client import PaymosError, PaymosHttpError, PaymosTrioClient, PaymosValidationError
from trio_paymos.watcher import (
    InvoiceSnapshot,
    start_invoice_watcher,
    watch_invoice,
    watch_invoices_concurrent,
)


def _inv_payload(
    invoice_id: str,
    status: str,
    *,
    is_test: bool = True,
    paid_late_at: int | None = None,
    updated_at: int = 1700000000,
    is_final: bool | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "invoice_id": invoice_id,
        "project_id": "prj_watch1",
        "status": status,
        "is_final": (
            status in ("paid", "paid_over", "underpaid", "expired", "cancelled")
            if is_final is None
            else is_final
        ),
        "is_test": is_test,
        "payment_url": f"https://checkout.paymos.io/invoice/{invoice_id}",
        "updated_at": updated_at,
    }
    if paid_late_at is not None:
        data["paid_late_at"] = paid_late_at
    return data


@pytest.mark.trio
async def test_watch_invoice_monotonic_transitions_and_regression_filtering(
    autojump_clock: Any,
) -> None:
    """watch_invoice yields ONLY strictly forward monotonic transitions, skipping duplicates and regressions."""
    sequence = [
        "awaiting_client",
        "awaiting_payment",
        "awaiting_payment",  # duplicate -> skipped
        "awaiting_client",   # stale out-of-order regression -> ignored!
        "confirming",
        "awaiting_payment",  # stale regression -> ignored!
        "paid",              # terminal -> emitted and stops
        "expired",           # must never even be polled
    ]
    idx = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal idx
        st = sequence[idx]
        idx += 1
        return httpx.Response(200, json=_inv_payload("inv_mono1", st))

    async with PaymosTrioClient(
        "pk_test_1",
        "sk_test_1",
        transport=httpx.MockTransport(handler),
        max_retries=0,
    ) as client:
        observed: list[InvoiceStatus] = []
        async for snap in watch_invoice(client, "inv_mono1", poll_interval=2.0, max_interval=10.0):
            observed.append(snap.status)

    assert observed == [
        InvoiceStatus.AWAITING_CLIENT,
        InvoiceStatus.AWAITING_PAYMENT,
        InvoiceStatus.CONFIRMING,
        InvoiceStatus.PAID,
    ]
    assert idx == 7  # stopped right after terminal 'paid'


@pytest.mark.trio
async def test_watch_invoice_retry_after_and_exponential_backoff(autojump_clock: Any) -> None:
    """watch_invoice honors Retry-After on HTTP 429 and 503 with Trio MockClock."""
    step = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal step
        step += 1
        if step == 1:
            return httpx.Response(200, json=_inv_payload("inv_ra1", "awaiting_payment"))
        if step == 2:
            return httpx.Response(
                429,
                headers={"Retry-After": "7", "Content-Type": "application/problem+json"},
                json={"status": 429, "title": "Too Many Requests", "detail": "Slow down.", "code": "rate_limit"},
            )
        if step == 3:
            return httpx.Response(
                503,
                headers={"Retry-After": "4", "Content-Type": "application/problem+json"},
                json={"status": 503, "title": "Service Unavailable", "detail": "Busy.", "code": "unavailable"},
            )
        return httpx.Response(200, json=_inv_payload("inv_ra1", "paid"))

    async with PaymosTrioClient(
        "pk_test_1",
        "sk_test_1",
        transport=httpx.MockTransport(handler),
        max_retries=0,
    ) as client:
        t0 = trio.current_time()
        snaps = [
            snap
            async for snap in watch_invoice(
                client,
                "inv_ra1",
                poll_interval=2.0,
                max_interval=15.0,
                backoff_factor=2.0,
            )
        ]
        elapsed = trio.current_time() - t0

    assert [s.status for s in snaps] == [InvoiceStatus.AWAITING_PAYMENT, InvoiceStatus.PAID]
    # Wait after step 1 (2.0s) + Retry-After 7s on 429 + Retry-After 4s on 503 = 13.0s
    assert elapsed == pytest.approx(13.0, abs=0.05)


@pytest.mark.trio
async def test_watch_invoice_timeout_and_early_break_cancel_scope_safety(
    autojump_clock: Any,
) -> None:
    """timeout stops cleanly via move_on_after, and early break never corrupts Trio's cancel stack."""
    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, json=_inv_payload("inv_open1", "awaiting_payment"))
    )
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=transport, max_retries=0) as client:
        t0 = trio.current_time()
        snaps = [
            snap
            async for snap in watch_invoice(
                client,
                "inv_open1",
                poll_interval=2.0,
                max_interval=6.0,
                timeout=9.0,
            )
        ]
        elapsed = trio.current_time() - t0
        assert [s.status for s in snaps] == [InvoiceStatus.AWAITING_PAYMENT]
        assert elapsed == pytest.approx(9.0, abs=0.05)

        # Early break from async generator must cleanly close without Trio CancelScope corruption
        gen = watch_invoice(client, "inv_open1", poll_interval=1.0, timeout=30.0)
        first = await gen.__anext__()
        assert first.status == InvoiceStatus.AWAITING_PAYMENT
        await gen.aclose()


@pytest.mark.trio
async def test_watch_invoice_preserves_paid_late_semantics_and_propagates_non_retryable(
    autojump_clock: Any,
) -> None:
    """paid_late invoices keep terminal expired/underpaid status with paid_late_at set (never 'paid')."""
    late_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json=_inv_payload("inv_late1", "expired", paid_late_at=1700000900),
        )
    )
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=late_transport, max_retries=0) as client:
        snaps = [snap async for snap in watch_invoice(client, "inv_late1")]
    assert len(snaps) == 1
    assert snaps[0].status == InvoiceStatus.EXPIRED
    assert snaps[0].paid_late_at == 1700000900
    assert snaps[0].is_paid_late is True
    assert snaps[0].is_terminal is True

    # Non-retryable 404 propagates immediately
    not_found_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            404,
            headers={"Content-Type": "application/problem+json"},
            json={"status": 404, "title": "Not Found", "detail": "Unknown invoice.", "code": "not_found"},
        )
    )
    async with PaymosTrioClient("pk_test_1", "sk_test_1", transport=not_found_transport, max_retries=0) as client:
        with pytest.raises(PaymosHttpError) as exc_info:
            async for _ in watch_invoice(client, "inv_missing1"):
                pass
        assert exc_info.value.status == 404


@pytest.mark.trio
async def test_watch_invoices_concurrent_nursery_capacity_limiter_and_cancellation(
    autojump_clock: Any,
) -> None:
    """watch_invoices_concurrent enforces CapacityLimiter(max_concurrency), closes channels, and handles cancellation."""
    in_flight = 0
    peak_in_flight = 0
    polls_per_invoice: dict[str, int] = {}

    class _BoundedPollTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal in_flight, peak_in_flight
            in_flight += 1
            peak_in_flight = max(peak_in_flight, in_flight)
            try:
                inv_id = request.url.path.rsplit("/", 1)[-1]
                count = polls_per_invoice.get(inv_id, 0) + 1
                polls_per_invoice[inv_id] = count
                await trio.sleep(0.5)
                if count == 1:
                    status = "awaiting_payment"
                elif count == 2:
                    status = "confirming"
                else:
                    status = "paid"
                return httpx.Response(200, json=_inv_payload(inv_id, status))
            finally:
                in_flight -= 1

    invoice_ids = [f"inv_batch{i}" for i in range(6)]
    async with PaymosTrioClient(
        "pk_test_1",
        "sk_test_1",
        transport=_BoundedPollTransport(),
        max_retries=0,
    ) as client:
        collected: dict[str, list[InvoiceStatus]] = {inv_id: [] for inv_id in invoice_ids}
        async with trio.open_nursery() as nursery:
            recv_ch = start_invoice_watcher(
                nursery,
                client,
                invoice_ids,
                max_concurrency=2,
                poll_interval=1.0,
                max_interval=5.0,
            )
            async with recv_ch:
                async for snap in recv_ch:
                    assert isinstance(snap, InvoiceSnapshot)
                    collected[snap.invoice_id].append(snap.status)

    assert peak_in_flight == 2  # CapacityLimiter(2) enforced across all 6 concurrent watchers!
    assert in_flight == 0
    for inv_id in invoice_ids:
        assert collected[inv_id] == [
            InvoiceStatus.AWAITING_PAYMENT,
            InvoiceStatus.CONFIRMING,
            InvoiceStatus.PAID,
        ]

    # Verify structured Trio cancellation cleanly closes send_channel and leaks zero tasks
    cancelled_inside = False

    class _ForeverOpenTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            await trio.sleep(0.2)
            inv_id = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, json=_inv_payload(inv_id, "awaiting_payment"))

    async with PaymosTrioClient(
        "pk_test_1",
        "sk_test_1",
        transport=_ForeverOpenTransport(),
        max_retries=0,
    ) as client:
        send_ch, recv_ch = trio.open_memory_channel(16)
        with trio.move_on_after(1.0) as scope:
            async with trio.open_nursery() as nursery:
                nursery.start_soon(
                    functools.partial(
                        watch_invoices_concurrent,
                        client,
                        ["inv_c1", "inv_c2"],
                        send_channel=send_ch,
                        max_concurrency=2,
                        poll_interval=5.0,
                    )
                )
                first_snap = await recv_ch.receive()
                assert first_snap.status == InvoiceStatus.AWAITING_PAYMENT
                await trio.sleep(10.0)
        cancelled_inside = scope.cancelled_caught
        assert cancelled_inside is True
        # send_channel was closed cleanly by async with send_channel: upon cancellation
        with pytest.raises((trio.EndOfChannel, trio.ClosedResourceError)):
            while True:
                recv_ch.receive_nowait()
        await recv_ch.aclose()


@pytest.mark.trio
async def test_round1_medium1_upfront_validation_and_medium2_graceful_early_close(
    autojump_clock: Any,
) -> None:
    """MEDIUM-1 upfront validation (even on empty ids / start_invoice_watcher) & MEDIUM-2 early break."""
    calls = 0

    class _SlowOpenTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            await trio.sleep(0.1)
            inv_id = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, json=_inv_payload(inv_id, "awaiting_payment"))

    async with PaymosTrioClient(
        "pk_test_1",
        "sk_test_1",
        transport=_SlowOpenTransport(),
        max_retries=0,
    ) as client:
        # MEDIUM-1: watch_invoices_concurrent validates ALL options even when invoice_ids is empty
        for bad_kwargs in (
            {"poll_interval": -1.0},
            {"max_interval": 1.0, "poll_interval": 2.0},
            {"timeout": 0.0},
            {"backoff_factor": 0.5},
            {"max_consecutive_errors": 0},
        ):
            send_ch, recv_ch = trio.open_memory_channel(4)
            with pytest.raises(PaymosValidationError):
                await watch_invoices_concurrent(client, [], send_channel=send_ch, **bad_kwargs)
            await recv_ch.aclose()

        # MEDIUM-1: start_invoice_watcher validates synchronously BEFORE spawning nursery tasks
        async with trio.open_nursery() as nursery:
            for ids, bad_kwargs in (
                ([], {"poll_interval": -1.0}),
                (["inv_1"], {"backoff_factor": 0.5}),
                (["inv_1"], {"max_consecutive_errors": 0}),
                (["bad_id"], {}),
                (["inv_1"], {"max_concurrency": 0}),
            ):
                with pytest.raises(PaymosValidationError):
                    start_invoice_watcher(nursery, client, ids, **bad_kwargs)
        assert calls == 0

        # MEDIUM-2: Consumer breaking out after 1 snapshot closes receive_channel cleanly
        # without crashing the caller's nursery with ExceptionGroup([BrokenResourceError])!
        seen: list[InvoiceSnapshot] = []
        async with trio.open_nursery() as nursery:
            recv = start_invoice_watcher(
                nursery,
                client,
                ["inv_early1", "inv_early2", "inv_early3"],
                max_buffer_size=0,
                max_concurrency=3,
                poll_interval=0.2,
                max_interval=1.0,
            )
            async with recv:
                async for snap in recv:
                    seen.append(snap)
                    break  # closes recv early while sibling tasks are still active!

        assert len(seen) == 1
        assert seen[0].status == InvoiceStatus.AWAITING_PAYMENT


@pytest.mark.trio
async def test_round1_medium3_is_final_consistency_stale_updated_at_and_monotonic_paid_late(
    autojump_clock: Any,
) -> None:
    """MEDIUM-3: Reject contradictory is_final, block stale same-rank updated_at, monotonic paid_late_at."""
    # 1. Contradictory is_final rejected in InvoiceSnapshot.from_wire
    with pytest.raises(PaymosError, match="is_final"):
        InvoiceSnapshot.from_wire(_inv_payload("inv_badf1", "paid", is_final=False))
    with pytest.raises(PaymosError, match="is_final"):
        InvoiceSnapshot.from_wire(_inv_payload("inv_badf2", "awaiting_payment", is_final=True))
    with pytest.raises(PaymosError, match="is_final"):
        InvoiceSnapshot.from_wire({**_inv_payload("inv_badf3", "paid"), "is_final": "yes"})

    # 2. Same-rank confirming <-> underpaid_waiting blocked when updated_at < last_snapshot.updated_at
    seq = [
        _inv_payload("inv_sr1", "confirming", updated_at=1700000100),
        _inv_payload("inv_sr1", "underpaid_waiting", updated_at=1700000200),  # newer -> emit
        _inv_payload("inv_sr1", "confirming", updated_at=1700000150),         # stale (< 200) -> ignore!
        _inv_payload("inv_sr1", "confirming", updated_at=1700000250),         # newer (>= 200) -> emit
        _inv_payload("inv_sr1", "paid", updated_at=1700000300),               # terminal -> emit & stop
    ]
    idx = 0

    def sr_handler(req: httpx.Request) -> httpx.Response:
        nonlocal idx
        body = seq[idx]
        idx += 1
        return httpx.Response(200, json=body)

    async with PaymosTrioClient(
        "pk_test_1",
        "sk_test_1",
        transport=httpx.MockTransport(sr_handler),
        max_retries=0,
    ) as client:
        snaps = [s async for s in watch_invoice(client, "inv_sr1", poll_interval=1.0)]
    assert [(s.status, s.updated_at) for s in snaps] == [
        (InvoiceStatus.CONFIRMING, 1700000100),
        (InvoiceStatus.UNDERPAID_WAITING, 1700000200),
        (InvoiceStatus.CONFIRMING, 1700000250),
        (InvoiceStatus.PAID, 1700000300),
    ]
