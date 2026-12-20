"""Trio structured-concurrency invoice settlement watchers.

Provides:
- :class:`InvoiceSnapshot`: immutable, validated invoice poll snapshot preserving
  ``invoice.paid_late`` semantics (``expired``/``underpaid`` with ``paid_late_at``
  set — never ``"paid"``).
- :func:`watch_invoice`: Trio async generator polling ``client.get_invoice(...)``
  with ``trio.sleep``, ``trio.move_on_after`` (never yielding inside a cancel scope),
  exponential backoff, ``Retry-After`` honoring on HTTP ``429``/``503``, strict
  monotonic status transition filtering, and clean ``trio.Cancelled`` propagation.
- :func:`watch_invoices_concurrent`: concurrent bounded-concurrency watcher using
  ``trio.open_nursery()``, ``trio.CapacityLimiter(max_concurrency)``, and
  ``trio.MemorySendChannel`` with guaranteed channel closure via ``async with send_channel:``.
- :func:`start_invoice_watcher`: ergonomic helper pairing ``trio.open_memory_channel``
  with an explicit caller-owned ``trio.Nursery``.
"""

from __future__ import annotations

import functools
import math
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

import trio

from .catalog import (
    LATE_PAYMENT_ALLOWED_STATUSES,
    MAX_UNIX_TIMESTAMP,
    InvoiceStatus,
    can_transition_invoice_status,
    is_settled_invoice_status,
    is_terminal_invoice_status,
    validate_hosted_checkout_url,
    validate_prefixed_invoice_id,
)
from .client import (
    PaymosError,
    PaymosHttpError,
    PaymosTrioClient,
    PaymosValidationError,
)
from .redactor import redact_secrets

__all__ = (
    "DEFAULT_BACKOFF_FACTOR",
    "DEFAULT_MAX_CONCURRENCY",
    "DEFAULT_MAX_CONSECUTIVE_ERRORS",
    "DEFAULT_MAX_INTERVAL",
    "DEFAULT_POLL_INTERVAL",
    "InvoiceSnapshot",
    "start_invoice_watcher",
    "watch_invoice",
    "watch_invoices_concurrent",
)

DEFAULT_POLL_INTERVAL = 2.0
DEFAULT_MAX_INTERVAL = 15.0
DEFAULT_BACKOFF_FACTOR = 1.5
DEFAULT_MAX_CONCURRENCY = 8
DEFAULT_MAX_CONSECUTIVE_ERRORS = 5
_RETRYABLE_WATCH_STATUSES = frozenset({429, 500, 502, 503, 504})
_MAX_RETRY_AFTER_WAIT = 300.0
_SAME_RANK_OPEN_STATUSES = frozenset(
    {InvoiceStatus.CONFIRMING, InvoiceStatus.UNDERPAID_WAITING}
)


@asynccontextmanager
async def _aclosing_async_gen(agen: AsyncIterator[Any]) -> AsyncIterator[Any]:
    try:
        yield agen
    finally:
        aclose = getattr(agen, "aclose", None)
        if callable(aclose):
            with trio.CancelScope(shield=True):
                await aclose()


@dataclass(frozen=True)
class InvoiceSnapshot:
    """Immutable, validated invoice state snapshot emitted by Trio settlement watchers."""

    invoice_id: str
    status: InvoiceStatus
    is_final: bool
    is_test: bool
    paid_late_at: int | None = None
    updated_at: int | None = None
    payment_url: str | None = None
    raw: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}), repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.raw, MappingProxyType):
            object.__setattr__(self, "raw", MappingProxyType(dict(self.raw)))
        expected_final = is_terminal_invoice_status(self.status)
        if not isinstance(self.is_final, bool) or self.is_final != expected_final:
            raise PaymosError(
                f"InvoiceSnapshot has contradictory is_final={self.is_final!r} "
                f"for status {self.status.value!r}."
            )
        if self.paid_late_at is not None:
            if self.status.value not in LATE_PAYMENT_ALLOWED_STATUSES:
                raise PaymosError(
                    "paid_late_at is only valid on terminal 'expired' or 'underpaid' invoices (never 'paid')."
                )

    @property
    def is_terminal(self) -> bool:
        """Return ``True`` iff ``status`` is one of the 5 terminal Paymos invoice states."""
        return is_terminal_invoice_status(self.status)

    @property
    def is_settled(self) -> bool:
        """Return ``True`` iff ``status`` is ``paid`` or ``paid_over``."""
        return is_settled_invoice_status(self.status)

    @property
    def is_paid_late(self) -> bool:
        """Return ``True`` iff this snapshot carries a late payment on an ``expired``/``underpaid`` invoice."""
        return (
            self.paid_late_at is not None
            and self.status.value in LATE_PAYMENT_ALLOWED_STATUSES
        )

    def __repr__(self) -> str:
        safe_url = redact_secrets(self.payment_url) if self.payment_url is not None else None
        return (
            f"InvoiceSnapshot(invoice_id={self.invoice_id!r}, status={self.status.value!r}, "
            f"is_final={self.is_final!r}, is_test={self.is_test!r}, "
            f"paid_late_at={self.paid_late_at!r}, updated_at={self.updated_at!r}, "
            f"payment_url={safe_url!r})"
        )

    @classmethod
    def from_wire(
        cls,
        payload: Mapping[str, Any],
        *,
        expected_invoice_id: str | None = None,
    ) -> InvoiceSnapshot:
        """Parse and validate a Paymos invoice wire payload into an :class:`InvoiceSnapshot`."""
        if not isinstance(payload, Mapping):
            raise PaymosError("Invoice wire payload must be a JSON object.")

        raw_id = payload.get("invoice_id")
        if not isinstance(raw_id, str):
            raise PaymosError("Invoice payload is missing invoice_id.")
        try:
            clean_id = validate_prefixed_invoice_id(raw_id)
        except ValueError as exc:
            raise PaymosError("Invoice payload contains invalid invoice_id.") from exc
        if expected_invoice_id is not None and clean_id != expected_invoice_id:
            raise PaymosError(
                f"Invoice snapshot mismatch: expected {expected_invoice_id!r}, got {clean_id!r}."
            )

        raw_status = payload.get("status")
        if not isinstance(raw_status, str):
            raise PaymosError("Invoice payload is missing status.")
        try:
            status = InvoiceStatus(raw_status)
        except ValueError as exc:
            raise PaymosError(f"Unsupported Paymos invoice status: {raw_status!r}.") from exc

        expected_final = is_terminal_invoice_status(status)
        raw_is_final = payload.get("is_final")
        if raw_is_final is None:
            is_final = expected_final
        elif not isinstance(raw_is_final, bool):
            raise PaymosError("Invoice payload contains non-boolean is_final.")
        elif raw_is_final != expected_final:
            raise PaymosError(
                f"Invoice payload has contradictory is_final={raw_is_final!r} "
                f"for status {status.value!r}."
            )
        else:
            is_final = raw_is_final

        is_test = payload.get("is_test")
        if not isinstance(is_test, bool):
            raise PaymosError("Invoice payload is missing boolean is_test.")

        paid_late_at = payload.get("paid_late_at")
        if paid_late_at is not None:
            if (
                isinstance(paid_late_at, bool)
                or not isinstance(paid_late_at, int)
                or not (1 <= paid_late_at <= MAX_UNIX_TIMESTAMP)
            ):
                raise PaymosError("Invoice payload contains invalid paid_late_at timestamp.")
            if status.value not in LATE_PAYMENT_ALLOWED_STATUSES:
                raise PaymosError(
                    "invoice.paid_late must keep terminal status in ('expired', 'underpaid'), never 'paid'."
                )

        updated_at = payload.get("updated_at")
        if updated_at is not None and (
            isinstance(updated_at, bool)
            or not isinstance(updated_at, int)
            or not (0 <= updated_at <= MAX_UNIX_TIMESTAMP)
        ):
            raise PaymosError("Invoice payload contains invalid updated_at timestamp.")

        checkout_url: str | None = None
        for key in ("hosted_checkout_url", "payment_url"):
            candidate = payload.get(key)
            if candidate is not None:
                if not isinstance(candidate, str):
                    raise PaymosError(f"Invoice payload contains non-string {key}.")
                try:
                    validate_hosted_checkout_url(candidate, expected_invoice_id=clean_id)
                except ValueError as exc:
                    raise PaymosError(
                        f"Invoice payload {key} failed Hosted Checkout allowlist or invoice_id binding."
                    ) from exc
                if checkout_url is None:
                    checkout_url = candidate

        return cls(
            invoice_id=clean_id,
            status=status,
            is_final=is_final,
            is_test=is_test,
            paid_late_at=paid_late_at,
            updated_at=updated_at,
            payment_url=checkout_url,
            raw=MappingProxyType(dict(payload)),
        )


def _validate_positive_finite(value: Any, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0.0
    ):
        raise PaymosValidationError(f"{name} must be a positive finite number.")
    return float(value)


def _validate_watch_options(
    *,
    poll_interval: float,
    max_interval: float,
    timeout: float | None,
    backoff_factor: float,
    max_consecutive_errors: int,
) -> tuple[float, float, float | None, float, int]:
    base_interval = _validate_positive_finite(poll_interval, "poll_interval")
    cap_interval = _validate_positive_finite(max_interval, "max_interval")
    if cap_interval < base_interval:
        raise PaymosValidationError("max_interval must be >= poll_interval.")

    if timeout is not None:
        total_timeout: float | None = _validate_positive_finite(timeout, "timeout")
    else:
        total_timeout = None

    if (
        isinstance(backoff_factor, bool)
        or not isinstance(backoff_factor, (int, float))
        or not math.isfinite(backoff_factor)
        or backoff_factor < 1.0
    ):
        raise PaymosValidationError("backoff_factor must be a finite number >= 1.0.")
    factor = float(backoff_factor)

    if (
        isinstance(max_consecutive_errors, bool)
        or not isinstance(max_consecutive_errors, int)
        or max_consecutive_errors < 1
    ):
        raise PaymosValidationError("max_consecutive_errors must be a positive integer.")

    return base_interval, cap_interval, total_timeout, factor, max_consecutive_errors


def _validate_concurrent_watch_args(
    invoice_ids: Sequence[str],
    *,
    max_concurrency: int,
    poll_interval: float,
    max_interval: float,
    timeout: float | None,
    backoff_factor: float,
    max_consecutive_errors: int,
) -> list[str]:
    if isinstance(invoice_ids, (str, bytes, bytearray)) or not isinstance(invoice_ids, Sequence):
        raise PaymosValidationError("invoice_ids must be a sequence of 'inv_*' strings.")
    if (
        isinstance(max_concurrency, bool)
        or not isinstance(max_concurrency, int)
        or max_concurrency < 1
    ):
        raise PaymosValidationError("max_concurrency must be a positive integer.")

    _validate_watch_options(
        poll_interval=poll_interval,
        max_interval=max_interval,
        timeout=timeout,
        backoff_factor=backoff_factor,
        max_consecutive_errors=max_consecutive_errors,
    )

    unique_ids: list[str] = []
    seen: set[str] = set()
    for raw_id in invoice_ids:
        try:
            clean_id = validate_prefixed_invoice_id(raw_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        if clean_id not in seen:
            seen.add(clean_id)
            unique_ids.append(clean_id)
    return unique_ids


async def watch_invoice(
    client: PaymosTrioClient,
    invoice_id: str,
    *,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    max_interval: float = DEFAULT_MAX_INTERVAL,
    timeout: float | None = None,
    backoff_factor: float = DEFAULT_BACKOFF_FACTOR,
    max_consecutive_errors: int = DEFAULT_MAX_CONSECUTIVE_ERRORS,
    clock: Callable[[], float] | None = None,
    poll_limiter: trio.CapacityLimiter | None = None,
) -> AsyncIterator[InvoiceSnapshot]:
    """Poll a Paymos invoice in Trio structured concurrency, yielding ONLY monotonic transitions.

    - Uses ``trio.sleep`` and ``trio.move_on_after`` (never ``yield``ing inside a
      ``CancelScope`` so early ``break`` and ``aclose()`` never corrupt Trio's cancel stack).
    - Respects ``Retry-After`` on HTTP ``429`` and ``503`` (and transient 5xx backoff).
    - Emits the initial :class:`InvoiceSnapshot` and every subsequent strictly forward
      monotonic transition (ignoring duplicates and out-of-order regressions) until a
      terminal state (``paid``, ``paid_over``, ``underpaid``, ``expired``, ``cancelled``)
      is reached.
    - Preserves ``invoice.paid_late`` semantics (``expired``/``underpaid`` with
      ``paid_late_at`` set — never ``"paid"``).
    - Propagates ``trio.Cancelled`` immediately.
    """
    try:
        clean_id = validate_prefixed_invoice_id(invoice_id)
    except ValueError as exc:
        raise PaymosValidationError(str(exc)) from exc

    base_interval, cap_interval, total_timeout, factor, max_consecutive_errors = (
        _validate_watch_options(
            poll_interval=poll_interval,
            max_interval=max_interval,
            timeout=timeout,
            backoff_factor=backoff_factor,
            max_consecutive_errors=max_consecutive_errors,
        )
    )

    now_fn: Callable[[], float] = clock if clock is not None else trio.current_time
    deadline: float | None = None if total_timeout is None else (now_fn() + total_timeout)

    last_snapshot: InvoiceSnapshot | None = None
    current_interval = base_interval
    consecutive_errors = 0

    while True:
        remaining: float | None = None
        if deadline is not None:
            remaining = deadline - now_fn()
            if remaining <= 0.0:
                return

        payload: dict[str, Any] | None = None
        retry_delay: float | None = None

        try:
            if remaining is not None:
                with trio.move_on_after(remaining) as fetch_scope:
                    if poll_limiter is not None:
                        async with poll_limiter:
                            payload = await client.get_invoice(clean_id)
                    else:
                        payload = await client.get_invoice(clean_id)
                if fetch_scope.cancelled_caught:
                    return
            else:
                if poll_limiter is not None:
                    async with poll_limiter:
                        payload = await client.get_invoice(clean_id)
                else:
                    payload = await client.get_invoice(clean_id)
        except PaymosHttpError as exc:
            if exc.status not in _RETRYABLE_WATCH_STATUSES:
                raise
            consecutive_errors += 1
            if consecutive_errors > max_consecutive_errors:
                raise
            ra = exc.retry_after_seconds
            if ra is not None:
                retry_delay = min(max(current_interval, ra), _MAX_RETRY_AFTER_WAIT)
            else:
                retry_delay = current_interval
            current_interval = min(current_interval * factor, cap_interval)

        if retry_delay is not None:
            if deadline is not None:
                rem_sleep = deadline - now_fn()
                if rem_sleep <= 0.0:
                    return
                with trio.move_on_after(rem_sleep) as sleep_scope:
                    await trio.sleep(retry_delay)
                if sleep_scope.cancelled_caught:
                    return
            else:
                await trio.sleep(retry_delay)
            continue

        assert payload is not None
        consecutive_errors = 0
        snapshot = InvoiceSnapshot.from_wire(payload, expected_invoice_id=clean_id)

        should_emit = False
        if last_snapshot is None:
            should_emit = True
        elif snapshot.status == last_snapshot.status:
            if snapshot.paid_late_at is not None and (
                last_snapshot.paid_late_at is None
                or snapshot.paid_late_at > last_snapshot.paid_late_at
            ):
                should_emit = True
        elif can_transition_invoice_status(last_snapshot.status, snapshot.status):
            is_same_rank = (
                last_snapshot.status in _SAME_RANK_OPEN_STATUSES
                and snapshot.status in _SAME_RANK_OPEN_STATUSES
            )
            if (
                is_same_rank
                and last_snapshot.updated_at is not None
                and snapshot.updated_at is not None
                and snapshot.updated_at < last_snapshot.updated_at
            ):
                should_emit = False
            else:
                should_emit = True

        if should_emit:
            last_snapshot = snapshot
            current_interval = base_interval
            # Yield OUTSIDE any trio.CancelScope!
            yield snapshot
            if snapshot.is_terminal:
                return
        else:
            current_interval = min(current_interval * factor, cap_interval)

        wait_seconds = current_interval
        if deadline is not None:
            rem_sleep = deadline - now_fn()
            if rem_sleep <= 0.0:
                return
            with trio.move_on_after(rem_sleep) as wait_scope:
                await trio.sleep(wait_seconds)
            if wait_scope.cancelled_caught:
                return
        else:
            await trio.sleep(wait_seconds)


async def _watch_single_to_channel(
    client: PaymosTrioClient,
    invoice_id: str,
    send_channel: trio.MemorySendChannel[InvoiceSnapshot],
    limiter: trio.CapacityLimiter,
    watcher_cancel_scope: trio.CancelScope | None = None,
    *,
    poll_interval: float,
    max_interval: float,
    timeout: float | None,
    backoff_factor: float,
    max_consecutive_errors: int,
    clock: Callable[[], float] | None,
) -> None:
    async with send_channel:
        agen = watch_invoice(
            client,
            invoice_id,
            poll_interval=poll_interval,
            max_interval=max_interval,
            timeout=timeout,
            backoff_factor=backoff_factor,
            max_consecutive_errors=max_consecutive_errors,
            clock=clock,
            poll_limiter=limiter,
        )
        async with _aclosing_async_gen(agen) as stream:
            async for snapshot in stream:
                try:
                    await send_channel.send(snapshot)
                except trio.BrokenResourceError:
                    if watcher_cancel_scope is not None:
                        watcher_cancel_scope.cancel()
                    return


async def watch_invoices_concurrent(
    client: PaymosTrioClient,
    invoice_ids: Sequence[str],
    *,
    send_channel: trio.MemorySendChannel[InvoiceSnapshot],
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    max_interval: float = DEFAULT_MAX_INTERVAL,
    timeout: float | None = None,
    backoff_factor: float = DEFAULT_BACKOFF_FACTOR,
    max_consecutive_errors: int = DEFAULT_MAX_CONSECUTIVE_ERRORS,
    clock: Callable[[], float] | None = None,
) -> None:
    """Watch multiple invoices concurrently using ``trio.open_nursery()`` + ``trio.CapacityLimiter``.

    Always closes ``send_channel`` via ``async with send_channel:`` on completion,
    error, or structured cancellation so downstream receivers observe ``EndOfChannel``.
    If the downstream ``receive_channel`` closes early, sibling watchers are cancelled
    gracefully instead of crashing the caller's nursery with ``BrokenResourceError``.
    """
    async with send_channel:
        unique_ids = _validate_concurrent_watch_args(
            invoice_ids,
            max_concurrency=max_concurrency,
            poll_interval=poll_interval,
            max_interval=max_interval,
            timeout=timeout,
            backoff_factor=backoff_factor,
            max_consecutive_errors=max_consecutive_errors,
        )

        if not unique_ids:
            return

        limiter = trio.CapacityLimiter(max_concurrency)
        async with trio.open_nursery() as nursery:
            for inv_id in unique_ids:
                worker_send = send_channel.clone()
                nursery.start_soon(
                    functools.partial(
                        _watch_single_to_channel,
                        client,
                        inv_id,
                        worker_send,
                        limiter,
                        nursery.cancel_scope,
                        poll_interval=poll_interval,
                        max_interval=max_interval,
                        timeout=timeout,
                        backoff_factor=backoff_factor,
                        max_consecutive_errors=max_consecutive_errors,
                        clock=clock,
                    )
                )


def start_invoice_watcher(
    nursery: trio.Nursery,
    client: PaymosTrioClient,
    invoice_ids: Sequence[str],
    *,
    max_buffer_size: int = 64,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    max_interval: float = DEFAULT_MAX_INTERVAL,
    timeout: float | None = None,
    backoff_factor: float = DEFAULT_BACKOFF_FACTOR,
    max_consecutive_errors: int = DEFAULT_MAX_CONSECUTIVE_ERRORS,
    clock: Callable[[], float] | None = None,
) -> trio.MemoryReceiveChannel[InvoiceSnapshot]:
    """Open a Trio memory channel and start :func:`watch_invoices_concurrent` in ``nursery``."""
    if (
        isinstance(max_buffer_size, bool)
        or not isinstance(max_buffer_size, int)
        or max_buffer_size < 0
    ):
        raise PaymosValidationError("max_buffer_size must be a non-negative integer.")
    unique_ids = _validate_concurrent_watch_args(
        invoice_ids,
        max_concurrency=max_concurrency,
        poll_interval=poll_interval,
        max_interval=max_interval,
        timeout=timeout,
        backoff_factor=backoff_factor,
        max_consecutive_errors=max_consecutive_errors,
    )
    send_channel: trio.MemorySendChannel[InvoiceSnapshot]
    receive_channel: trio.MemoryReceiveChannel[InvoiceSnapshot]
    send_channel, receive_channel = trio.open_memory_channel(max_buffer_size)
    nursery.start_soon(
        functools.partial(
            watch_invoices_concurrent,
            client,
            unique_ids,
            send_channel=send_channel,
            max_concurrency=max_concurrency,
            poll_interval=poll_interval,
            max_interval=max_interval,
            timeout=timeout,
            backoff_factor=backoff_factor,
            max_consecutive_errors=max_consecutive_errors,
            clock=clock,
        )
    )
    return receive_channel
