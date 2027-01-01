# Changelog

All notable changes to `trio-paymos` are documented in this file.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- `PaymosTrioClient`: Idiomatic Trio structured-concurrency async client backed by `httpx.AsyncClient` with `trio.fail_after` cancellation scopes, locked `https://api.paymos.io` origin (with strict `bool` canonical loopback opt-in), `follow_redirects=False` 3xx rejection, streaming `<= 1 MiB` wire and decompression-bomb cap, strict RFC 8259 JSON parsing, and RFC 9457 `ProblemDetails` handling.
- Full Merchant API v1 typed async operations: invoices (`create_invoice`, `get_invoice`, `list_invoices`, `iter_invoices`, `cancel_invoice`, `confirm_payment`, `simulate_invoice_payment`), server-calculated refunds (`create_refund`, `get_refund`, `list_refunds`, `simulate_refund`), Payment Channels & deposits (`list_payment_channels`, `create_payment_channel`, `get_payment_channel`, `block_payment_channel`, `unblock_payment_channel`, `list_payment_channel_deposits`, `get_payment_channel_deposit`, `simulate_payment_channel_deposit`), Payout balances & withdrawals (`get_balances`, `create_withdrawal`, `get_withdrawal`, `list_withdrawals`, `cancel_withdrawal`, `simulate_withdrawal_completion`), and unsigned `get_time`.
- Trio structured-concurrency invoice settlement watchers (`watch_invoice`, `watch_invoices_concurrent`, `start_invoice_watcher`, `InvoiceSnapshot`) using `trio.open_nursery()`, `trio.CapacityLimiter`, `trio.open_memory_channel()`, `trio.sleep`, and `trio.move_on_after`, enforcing monotonic `InvoiceStatus` transitions, `Retry-After` backoff on `429`/`503`, `invoice.paid_late` terminal status preservation, and clean `trio.Cancelled` propagation.
- Zero-network-dependency canonical `catalog`, `signer`, `webhook`, `problem`, and strictly O(N) fail-closed `redactor` modules verified against all 20/20 `contract.json` conformance vectors.
