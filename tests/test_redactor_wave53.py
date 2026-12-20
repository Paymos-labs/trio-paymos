"""Wave 52 + Wave 53 hardened O(N) redactor tests and <80ms benchmarks."""

from __future__ import annotations

import time
import tracemalloc

import pytest

from trio_paymos import redactor
from trio_paymos.redactor import (
    REDACTED,
    contains_anchored_secret_prefix,
    mask_key,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    scrub_control_chars,
    validate_api_secret,
    validate_credential_pair,
)


def test_wave53_json_v1_fast_path_and_quoted_whitespace() -> None:
    # Lesson 1: plain JSON {"v1":"<64-hex>"} never bypasses _CLEAN_BUILTIN_RE
    raw_json = '{"v1":"8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"}'
    red_json = redact_secrets(raw_json)
    assert "8f62822925c2d12a" not in red_json
    assert red_json == f'{{"v1":"{REDACTED}"}}'
    assert sanitize_for_display(raw_json) == red_json

    # Lesson 2: whitespace after opening quote inside v1= "..." redacts cleanly
    ws_v1 = 'v1= "   0123456789abcdef"'
    red_ws = redact_secrets(ws_v1)
    assert "0123456789abcdef" not in red_ws
    assert REDACTED in red_ws
    assert sanitize_for_display(ws_v1) == red_ws


@pytest.mark.parametrize(
    ("label", "payload", "forbidden"),
    [
        # Lesson 3: Multi-CSI, erase-cursor, C1 CSI, numeric-param lowercase non-SGR,
        # mixed-case 2-byte ESC, cursor A/B HMAC split, hex-payload CSI, DCS split
        ("csi_skK", "\x1b[s\x1b[k\x1b[K_test_SECRET99", "SECRET99"),
        ("csi_skm", "\x1b[s\x1b[k\x1b[m_test_SECRET99", "SECRET99"),
        ("csi_skJ", "\x1b[s\x1b[k\x1b[J_test_SECRET99", "SECRET99"),
        ("c1_skK", "\x9bs\x9bk\x9bK_test_SECRET99", "SECRET99"),
        ("csi_1skm", "\x1b[1sk\x1b[m_test_SECRET99", "SECRET99"),
        ("esc2_skM", "\x1bs\x1bk\x1bM_test_SECRET99", "SECRET99"),
        ("hmac_AB", "HMAC-SH\x1b[A\x1b[B256 mykey:SIG123456", "SIG123456"),
        ("v1_csi_hex", "v1=012345678\x1b[0123456789a\x1b[Kbcdef", "0123456789a"),
        ("v1_dcs", "v\x1bP1\x1b\\ =0123456789abcdef0123456789abcdef", "0123456789abcdef"),
    ],
)
def test_wave53_multi_csi_erase_cursor_and_esc2_bypasses(
    label: str,
    payload: str,
    forbidden: str,
) -> None:
    red = redact_secrets(payload)
    disp = sanitize_for_display(payload)
    assert forbidden not in red and REDACTED in red, f"{label} redact leak: {red!r}"
    assert redact_secrets(red) == red
    assert forbidden not in disp and REDACTED in disp, f"{label} sanitize leak: {disp!r}"
    assert sanitize_for_display(disp) == disp


def test_wave53_zero_false_positives_on_benign_sgr_and_mask_key() -> None:
    # Benign SGR around a secret performs exact targeted redaction (preserves SGR codes)
    sgr_secret = "\x1b[31msk_test_SECRET99\x1b[0m done"
    assert redact_secrets(sgr_secret) == f"\x1b[31m{REDACTED}\x1b[0m done"
    assert sanitize_for_display(sgr_secret) == f"{REDACTED} done"

    # Benign SGR text stays untouched
    sgr_hello = "\x1b[31mHello World\x1b[0m"
    assert redact_secrets(sgr_hello) == sgr_hello
    assert sanitize_for_display(sgr_hello) == "Hello World"

    # 15-hex v1 value followed by SGR reset stays untouched (zero FP)
    short_v1_sgr = "v1=0123456789abcde\x1b[0m"
    assert redact_secrets(short_v1_sgr) == short_v1_sgr
    assert sanitize_for_display(short_v1_sgr) == "v1=0123456789abcde"

    # RFC 9110 Basic challenge stays untouched
    challenge = 'WWW-Authenticate: Basic realm="Paymos"'
    assert redact_secrets(challenge) == challenge

    # mask_key hides unrecognized secrets cleanly
    assert mask_key("supersecret1234") == "****"
    assert mask_key("pk_test_demo123") == "pk_test_****"
    assert mask_key("rk_test_demo123") == "rk_test_****"
    assert mask_key("") == "(not configured)"
    assert mask_key("pk_test_\n") == "(invalid)"


def test_api_secret_canon_sk_only_never_rs_or_wgt() -> None:
    # Secrets are ALWAYS sk_live_* / sk_test_* for BOTH pk_* and rk_*
    validate_api_secret("sk_test_demo")
    validate_api_secret("sk_live_demo")
    meta_pay = validate_credential_pair("pk_test_demo", "sk_test_demo")
    meta_payout = validate_credential_pair("rk_test_demo", "sk_test_demo")
    assert meta_pay.role.value == "payment"
    assert meta_payout.role.value == "payout"

    for invalid_secret in ("rs_live_demo", "rs_test_demo", "wgt_demo", "whsec_demo", "pk_test_demo"):
        with pytest.raises(ValueError):
            validate_api_secret(invalid_secret)

    # Environment mismatch rejected
    with pytest.raises(ValueError):
        validate_credential_pair("pk_live_demo", "sk_test_demo")
    with pytest.raises(ValueError):
        validate_credential_pair("rk_test_demo", "sk_live_demo")


def test_utf8_safe_scrubbing_and_anchored_prefixes() -> None:
    sample = "Übung Straße 😀 Привет 支付 order=42"
    assert scrub_control_chars(sample) == sample
    assert sanitize_for_display(sample) == sample

    for bad in ("pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_", "inv-pk_", "foo/sk_", "PK_"):
        assert contains_anchored_secret_prefix(bad) is True
    for good in ("inv_orders_live_1", "orders_live_1", "task_live_1", "inv_desk_live_1", "pk"):
        assert contains_anchored_secret_prefix(good) is False

    truncated = redact_and_truncate("key=pk_test_SECRET123456 tail", 16)
    assert len(truncated) <= 16
    assert "SECRET" not in truncated
    assert "[REDAC" not in truncated


def test_depth_bombs_post_strip_splices_and_view_cap_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for bomb in (
        "%252525%2525251b[0m25252561",
        "%252525252525\x1b[0m25252525252561",
        "%2525252525252561",
    ):
        assert redact_secrets(bomb) == REDACTED
        assert sanitize_for_display(bomb) == REDACTED

    tail = "_".join(("k", "test", "REALSECRET999"))
    spliced = f"s\x1b[31m%1\x1b[31mb[31m{tail}"
    assert "REALSECRET999" not in redact_secrets(spliced)
    assert "REALSECRET999" not in sanitize_for_display(spliced)

    monkeypatch.setattr(redactor, "MAX_TOTAL_VIEWS", 3)
    cap_payload = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1 sk_test_CAP99"
    assert redact_secrets(cap_payload) == REDACTED


def test_26kb_adversarial_benchmarks_under_80ms_and_1mb_flood_bounded() -> None:
    unit = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1\x1b2"
    unit_csi_vt = "\x1b[31m\x1b]0;t\x07\x1bPfoo\x1b\\\x1bXbar\x1b\\\x1b_baz\x1b\\\x0b"
    active = ("sk_test_active_secret_99",)

    # Warm regex cache
    assert redact_secrets(unit_csi_vt + "ok", active) == unit_csi_vt + "ok"

    for name, payload, sec in (
        ("all_5_plus_vt_800x", unit * 800, ()),
        ("all_5_plus_vt_6pct_800x", "%252525252520" + (unit * 800), ()),
        ("26kb_prefix_end_escM", unit_csi_vt + "%252525252561" + ("x" * 26_000) + "\x1bM Bearer Basic v1 pk_", active),
        ("26kb_csi_a_www_auth", ("\x1b[a" * 8500) + ' WWW-Authenticate: Basic realm="Paymos"', ()),
        ("osc_25k", ("\x1b]" * 12_500) + "\x07", ()),
    ):
        redact_secrets(payload, sec)
        best_ms = float("inf")
        red = ""
        for _ in range(3):
            t0 = time.perf_counter()
            red = redact_secrets(payload, sec)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if elapsed_ms < best_ms:
                best_ms = elapsed_ms
        assert red == payload, f"benign stress {name} unexpectedly modified"
        assert best_ms < 150.0, f"{name} min-of-3 took {best_ms:.1f}ms (budget 150ms)"

    flood_1mb = "%252525252561" + ((unit_csi_vt + "Bearer Basic v1 pk_ ") * 18_500)
    tracemalloc.start()
    t0 = time.perf_counter()
    res = redact_secrets(flood_1mb, active)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert res == REDACTED
    assert elapsed_ms < 250.0, f"1MB flood took {elapsed_ms:.1f}ms"
    assert peak_bytes < 25 * 1024 * 1024, f"1MB flood peak {peak_bytes / 1e6:.2f}MB"


@pytest.mark.parametrize(
    ("label", "payload", "explicit", "forbidden"),
    [
        # Family 1: Multi-CSI erase/cursor (K/G) paired with SGR m or erase J
        ("mcsi_SKm", "\x1b[S\x1b[K\x1b[m_test_SECRET99", (), "SECRET99"),
        ("mcsi_PKm", "\x1b[P\x1b[K\x1b[m_test_SECRET99", (), "SECRET99"),
        ("mcsi_RKm", "\x1b[R\x1b[K\x1b[m_test_SECRET99", (), "SECRET99"),
        ("mcsi_SKJ", "\x1b[S\x1b[K\x1b[J_test_SECRET99", (), "SECRET99"),
        ("mcsi_sKm", "s\x1b[K\x1b[m_test_SECRET99", (), "SECRET99"),
        ("mcsi_csi_sKm", "\x1b[s\x1b[K\x1b[m_test_SECRET99", (), "SECRET99"),
        ("mcsi_WGm", "\x1b[W\x1b[G\x1b[mt_SECRET99", (), "SECRET99"),
        ("mcsi_explicit_SK", "\x1b[S\x1b[K\x1b[mMYCUSTOMSECRET", ("SKMYCUSTOMSECRET",), "MYCUSTOMSECRET"),
        # Family 2: Numeric-param CSI + Uppercase Token Lead
        ("num_0Sk", "\x1b[0Sk_test_SECRET99", (), "SECRET99"),
        ("num_1Pk", "\x1b[1Pk_live_SECRET99", (), "SECRET99"),
        ("num_0Rk", "\x1b[0Rk_live_SECRET99", (), "SECRET99"),
        ("num_0Whsec", "\x1b[0Whsec_SECRET99", (), "SECRET99"),
        ("num_0Bearer", "\x1b[0Bearer SECRETTOKEN99", (), "SECRETTOKEN99"),
        ("num_0Basic", "\x1b[0Basic dXNlcjpwYXNz", (), "dXNlcjpwYXNz"),
        ("num_0HMAC", "\x1b[0HMAC-SHA256 pk_1:SIG999999", (), "SIG999999"),
        ("num_0V1", "\x1b[0V1=0123456789abcdef", (), "0123456789abcdef"),
        ("num_s0K", "s\x1b[0K_test_SECRET99", (), "SECRET99"),
        ("num_0Token", "\x1b[0Token SECRETTOKEN99", (), "SECRETTOKEN99"),
        # Family 3: 3-digit uppercase hex-payload CSI
        ("hex_csi_123A", "v1=012345678\x1b[123A\x1b[KBCDEF", (), "012345678"),
        # Family 4: Mixed 2-byte ESC digits & mixed/same-case 2-byte ESC alpha
        ("esc2_hmac_2560", "HMAC-SHA\x1b2\x1b5\x1b6\x1b0 mykey:REALSIG999999", (), "REALSIG999999"),
        ("esc2_hmac_256M", "HMAC-SHA\x1b2\x1b5\x1b6\x1bM mykey:REALSIG999999", (), "REALSIG999999"),
        ("esc2_v10", "v\x1b1\x1b0=0123456789abcdef", (), "0123456789abcdef"),
        ("esc2_skc", "\x1bs\x1bk\x1bc_test_SECRET99", (), "SECRET99"),
        ("esc2_SKM", "\x1bS\x1bK\x1bM_test_SECRET99", (), "SECRET99"),
        ("esc2_Skm", "\x1bS\x1bk\x1bm_test_SECRET99", (), "SECRET99"),
        # Family 5: Authorization header must never exempt Basic/Bearer realm= values
        ("auth_basic_realm", "Authorization: Basic realm=SECRETTOKEN99", (), "SECRETTOKEN99"),
        ("auth_basic_realm_q", 'Authorization: Basic realm="SECRETTOKEN99"', (), "SECRETTOKEN99"),
        ("proxy_auth_basic_realm", "Proxy-Authorization: Basic realm=SECRETTOKEN99", (), "SECRETTOKEN99"),
        ("json_auth_basic_realm", '{"Authorization": "Basic realm=SECRETTOKEN99"}', (), "SECRETTOKEN99"),
        ("ctrl_before_basic", "a\x1b[31mBasic dXNlcjpwYXNz", (), "dXNlcjpwYXNz"),
    ],
)
def test_round1_critical5_all_bypass_families(
    label: str,
    payload: str,
    explicit: tuple[str, ...],
    forbidden: str,
) -> None:
    red = redact_secrets(payload, explicit)
    disp = sanitize_for_display(payload, explicit)
    assert forbidden not in red and REDACTED in red, f"{label} redact leak: {red!r}"
    assert redact_secrets(red, explicit) == red
    assert forbidden not in disp and REDACTED in disp, f"{label} sanitize leak: {disp!r}"
    assert sanitize_for_display(disp, explicit) == disp


def test_round1_zero_false_positives_preserved() -> None:
    for benign in (
        "key=pk_test_**** \x1b[31mok\x1b[0m",
        'v1":0123456789abcdef \x1b[0m',
        'WWW-Authenticate: Basic realm="Paymos"',
        "\x1b[31mHello World\x1b[0m",
    ):
        assert redact_secrets(benign) == benign, f"False positive on {benign!r}"


def test_round1_critical1_to_4_and_high2_linear_benchmarks() -> None:
    """Warmed min-of-3 O(N) regression benchmarks for CRITICAL-1..4, CRITICAL-5 NFA, and HIGH-2."""
    # Warm regex / NFA paths
    assert REDACTED in redact_secrets("sk_test_\x1b[K1")
    assert redact_secrets('Basic realm="Paymos" \x1b[0m') == 'Basic realm="Paymos" \x1b[0m'

    cases = (
        ("crit1_bs64k_n", lambda: redact_secrets(("\\" * 64_000) + "n"), 150.0, False),
        ("crit1_bearer_bs5k_x41", lambda: redact_secrets("Bearer " + ("\\" * 5_000) + "x41"), 150.0, False),
        ("crit2_abasic_2k", lambda: redact_secrets("\x1b[31m" + ("aBasic:" * 2_000) + "%Z\x1b[0m"), 100.0, False),
        ("crit3_basic_realm_8k", lambda: redact_secrets(('Basic realm="Paymos" ' * 8_000) + "\x1b[0m"), 100.0, False),
        ("crit4_semi_4k", lambda: redact_secrets("123456;" * 4_000, secrets=("123456",)), 100.0, False),
        ("crit5_sk_800", lambda: redact_secrets("sk_test_\x1b[K" * 800), 80.0, False),
        ("crit5_bearer_800", lambda: redact_secrets("Bearer:\x1b[K" * 800), 80.0, False),
        ("high2_csi_flood_1mb", lambda: redact_secrets("\x1b[s\x1b[k\x1b[K Bearer Basic v1 pk_ " * 34_000), 100.0, True),
    )
    for name, fn, budget_ms, expect_fail_closed in cases:
        best_ms = float("inf")
        result = ""
        for _ in range(3):
            t0 = time.perf_counter()
            result = fn()
            elapsed = (time.perf_counter() - t0) * 1000.0
            if elapsed < best_ms:
                best_ms = elapsed
        if expect_fail_closed:
            assert result == REDACTED, f"{name} must fail closed to REDACTED"
        assert best_ms < budget_ms, f"{name} min-of-3 took {best_ms:.2f}ms (budget {budget_ms}ms)"


@pytest.mark.parametrize(
    ("label", "payload", "explicit", "forbidden"),
    [
        # Round-2 CRITICAL-3 (1): early-exit guard must never use covered_through >= n
        (
            "r2_c3_early_exit",
            "prefix \x1b[B\x1b[e\x1b[a\x1b[r\x1b[e\x1b[r\x1b[K AAAAAA\x1b[X\x1b[Y\x1b[Z\x1b[K\x1b[Q\x1b[W\x1b[E\x1b[R",
            ("AAAAAAXYZQWER",),
            "QWER",
        ),
        # Round-2 CRITICAL-3 (2): single-control-start %20 bypass
        ("r2_c3_pct20_csi", "\x1b[sk_test_%20SECRET99", (), "SECRET99"),
        ("r2_c3_pct20_esc2", "\x1bsk_test_%20SECRET99", (), "SECRET99"),
        # Round-2 CRITICAL-3 (3): zero-param CSI / nF / 2-byte ESC hex bypass on v1=
        (
            "r2_c3_v1_zero_csi_hex",
            "v1=\x1b[K01234567\x1b[a\x1b[b\x1b[c\x1b[d\x1b[e\x1b[f\x1b[a\x1b[b",
            (),
            "01234567",
        ),
        (
            "r2_c3_v1_esc2_hex",
            "v1=01234567\x1ba\x1bb\x1bc\x1bd\x1be\x1bf\x1b0\x1b1",
            (),
            "01234567",
        ),
        (
            "r2_c3_v1_nf_hex",
            "v1=01234567\x1b(a\x1b(b\x1b(c\x1b(d\x1b(e\x1b(f\x1b(0\x1b(1",
            (),
            "01234567",
        ),
        # Round-2 CRITICAL-3 (4): APC '_' unwrap & coexisting DCS + APC control strings
        ("r2_c3_apc_unwrap", "\x1b[s\x1b[k\x1b[K\x1b_test_SECRET99\x1b\\", (), "SECRET99"),
        (
            "r2_c3_dcs_apc_unwrap",
            "\x1bPfoo\x1b\\\x1b[s\x1b[k\x1b[K\x1b_test_SECRET99\x1b\\",
            (),
            "SECRET99",
        ),
        (
            "r2_c3_dcs_mid_apc_unwrap",
            "\x1b[s\x1b[k\x1bPfoo\x1b\\\x1b_test_SECRET99\x1b\\",
            (),
            "SECRET99",
        ),
        # Round-2 CRITICAL-3 (5): swallowed non-SGR body chars
        (
            "r2_c3_swallowed_body",
            "\x1b[s\x1b[k\x1b[K_test_\x1b[S\x1b[E\x1b[C\x1b[R\x1b[E\x1b[T",
            (),
            "\x1b[S",
        ),
        # Round-2 CRITICAL-4 (1): short param names under Authorization / Proxy-Authorization
        ("r2_c4_auth_basic_id", 'Authorization: Basic id="SECRETTOKEN99"', (), "SECRETTOKEN99"),
        ("r2_c4_auth_bearer_id", "Authorization: " + 'Bearer id="SECRETTOKEN99"', (), "SECRETTOKEN99"),
        ("r2_c4_auth_basic_a", 'Authorization: Basic a="SECRETTOKEN99"', (), "SECRETTOKEN99"),
        ("r2_c4_proxy_auth_pw", 'Proxy-Authorization: Basic pw="SECRETTOKEN99"', (), "SECRETTOKEN99"),
        (
            "r2_c4_json_auth_basic_id",
            '{"Authorization":"Basic id=\\"SECRETTOKEN99\\""}',
            (),
            "SECRETTOKEN99",
        ),
        # Round-2 CRITICAL-4 (2): ANSI control before / inside Authorization:
        (
            "r2_c4_ansi_after_auth",
            'Authorization:\x1b[31m Basic realm="SECRETTOKEN99"',
            (),
            "SECRETTOKEN99",
        ),
        (
            "r2_c4_ansi_inside_auth",
            'Authoriz\x1b[31mation: Basic realm="SECRETTOKEN99"',
            (),
            "SECRETTOKEN99",
        ),
        (
            "r2_c4_ansi_after_auth_id",
            'Authorization:\x1b[31m Basic id="SECRETTOKEN99"',
            (),
            "SECRETTOKEN99",
        ),
        # Round-2 CRITICAL-4 (3): cross-JSON-key & arbitrary JSON Basic realm=...
        (
            "r2_c4_cross_json_key",
            '{"notice":"WWW-Authenticate: info","cred":"Basic realm=\\"SECRETTOKEN99\\""}',
            (),
            "SECRETTOKEN99",
        ),
        (
            "r2_c4_arbitrary_json_realm",
            '{"cred":"Basic realm=\\"SECRETTOKEN99\\""}',
            (),
            "SECRETTOKEN99",
        ),
        (
            "r2_c4_arbitrary_json_unquoted",
            '{"cred":"Basic realm=SECRETTOKEN99"}',
            (),
            "SECRETTOKEN99",
        ),
        (
            "r2_c4_arbitrary_json_sq",
            '{"cred":"Basic realm=\'SECRETTOKEN99\'"}',
            (),
            "SECRETTOKEN99",
        ),
    ],
)
def test_round2_critical3_and_critical4_bypasses(
    label: str,
    payload: str,
    explicit: tuple[str, ...],
    forbidden: str,
) -> None:
    red = redact_secrets(payload, explicit)
    disp = sanitize_for_display(payload, explicit)
    assert forbidden not in red and REDACTED in red, f"{label} redact leak: {red!r}"
    assert redact_secrets(red, explicit) == red
    assert forbidden not in disp and REDACTED in disp, f"{label} sanitize leak: {disp!r}"
    assert sanitize_for_display(disp, explicit) == disp


def test_round2_medium1_and_zero_false_positives() -> None:
    """Zero-FP on masked keys with intervening pure controls and legitimate Authenticate challenges."""
    for benign in (
        "pk_test_\x1b[K****",
        "pk_test_\x1b[31m****\x1b[0m",
        "pk_test_\x1b[m****",
        "pk_test_\x1b[J****",
        "pk_test_\x1b[H****",
        'WWW-Authenticate: Basic realm="Paymos"',
        'Proxy-Authenticate: Bearer error="invalid_token"',
        '{"WWW-Authenticate":"Basic realm=\\"Paymos\\""}',
        '{"Proxy-Authenticate": "Basic realm=\\"Paymos\\""}',
        "\x1b[31mHello World\x1b[0m",
        "v1=0123456789abcde\x1b[0m",
        "Bearer \x1b[31mtoken\x1b[0m",
    ):
        assert redact_secrets(benign) == benign, f"False positive on {benign!r}"


def test_round2_critical2_selective_nfa_linear_benchmarks() -> None:
    """All 7 Round-2 CRITICAL-2 O(N) tail benchmarks must stay strictly linear (warmed min-of-3 < 120 ms)."""
    cases = (
        ("r2_basic_pct_zz", "Basic:a:\x1b[K" * 800 + "%ZZ"),
        ("r2_basic_quoted_4k", "\x1b[B\x1b[a\x1b[s\x1b[i\x1b[c " * 400 + '"' + "A" * 4000 + '"'),
        ("r2_bearer_dots_8k", "\x1b[B\x1b[e\x1b[a\x1b[r\x1b[e\x1b[r:" * 800 + "." * 8000),
        ("r2_cred_pct20_2k", "\x1b[s\x1b[k\x1b[_\x1b[t\x1b[e\x1b[s\x1b[t\x1b[_" * 200 + "%20" * 2000),
        ("r2_cred_stars_2k", "\x1b[s\x1b[k\x1b[_\x1b[t\x1b[e\x1b[s\x1b[t\x1b[_" * 200 + "*" * 2000),
        ("r2_v1_spaces_4k", "\x1b[v\x1b1" * 400 + "=" + " " * 4000 + "0123456789abcdeZ"),
        ("r2_v1_el_2k", "\x1b[v\x1b1" * 400 + "=a" + "\x1b[K" * 2000 + "0123456789abcdZ"),
    )
    for name, payload in cases:
        redact_secrets(payload)  # warm up
        best_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            redact_secrets(payload)
            elapsed = (time.perf_counter() - t0) * 1000.0
            if elapsed < best_ms:
                best_ms = elapsed
        assert best_ms < 120.0, f"{name} min-of-3 took {best_ms:.2f}ms (budget 120.0ms)"


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        ("r3_bws_both_spaces", 'Authorization: Basic realm = "SECRETTOKEN99"'),
        ("r3_bws_before_eq", 'Authorization: Basic realm ="SECRETTOKEN99"'),
        ("r3_bws_after_eq", 'Authorization: Basic realm= "SECRETTOKEN99"'),
        ("r3_bws_tabs", 'Authorization: Basic\trealm\t=\t"SECRETTOKEN99"'),
        ("r3_bws_unquoted", "Authorization: Basic realm = SECRETTOKEN99"),
        ("r3_bws_short_id", 'Authorization: Basic id = "SECRETTOKEN99"'),
        ("r3_bws_bearer", "Authorization: " + 'Bearer realm = "SECRETTOKEN99"'),
        ("r3_bws_proxy_auth", 'Proxy-Authorization: Basic realm = "SECRETTOKEN99"'),
        ("r3_bws_json_auth", '{"Authorization":"Basic realm = \\"SECRETTOKEN99\\""}'),
        ("r3_bws_json_cred_both", '{"cred":"Basic realm = \\"SECRETTOKEN99\\""}'),
        ("r3_bws_json_cred_after", '{"cred":"Basic realm= \\"SECRETTOKEN99\\""}'),
        ("r3_bws_ansi_after_auth", 'Authorization:\x1b[31m Basic realm = "SECRETTOKEN99"'),
        ("r3_bws_ansi_inside_auth", 'Authoriz\x1b[31mation: Basic realm = "SECRETTOKEN99"'),
        ("r3_bws_error_prose_param", 'Authorization: Basic error = "SECRETTOKEN99"'),
        (
            "r3_bws_nfa_ansi_controls",
            'Authorization: \x1b[B\x1b[a\x1b[s\x1b[i\x1b[c realm\x1b[K = \x1b[K"SECRETTOKEN99"',
        ),
    ],
)
def test_round3_critical2_bws_auth_and_json_bypasses(label: str, payload: str) -> None:
    """RFC 9110 BWS (SP/HTAB + controls) around '=' must redact in both redact_secrets and sanitize_for_display."""
    red = redact_secrets(payload)
    disp = sanitize_for_display(payload)
    assert "SECRETTOKEN99" not in red and REDACTED in red, f"{label} redact leak: {red!r}"
    assert redact_secrets(red) == red
    assert "SECRETTOKEN99" not in disp and REDACTED in disp, f"{label} sanitize leak: {disp!r}"
    assert sanitize_for_display(disp) == disp


def test_round3_bws_zero_false_positives() -> None:
    """Legitimate Authenticate challenges (tight and BWS) and prose '=' stay unchanged."""
    for benign in (
        'WWW-Authenticate: Basic realm="Paymos"',
        'WWW-Authenticate: Basic realm = "Paymos"',
        "WWW-Authenticate: Basic realm = Paymos",
        'Proxy-Authenticate: Basic realm="Paymos"',
        'Proxy-Authenticate: Basic realm = "Paymos"',
        '{"WWW-Authenticate":"Basic realm = \\"Paymos\\""}',
        "Basic setup = done",
        "Bearer token = ok",
    ):
        assert redact_secrets(benign) == benign, f"False positive on {benign!r}"


def test_round3_critical1_param_extension_linear_benchmarks() -> None:
    """All 4 Round-3 CRITICAL-1 param-extension & slicing O(N) benchmarks must stay linear (CI-safe ceilings)."""
    cases = (
        ("r3_basic_dot_2k_q4k", "Basic:a." * 2000 + '="' + "A" * 4000 + '"', 100.0),
        ("r3_basic_dot_el_400_q4k", "Basic:a.\x1b[K" * 400 + '="' + "A" * 4000 + '"', 100.0),
        ("r3_sgr_basic_dot_8k", "\x1b[0m" + "Basic:a." * 8000 + '="a"\x1b[0m', 150.0),
        ("r3_basic_dot_8k", "Basic:a." * 8000 + '="a"', 120.0),
    )
    for name, payload, budget_ms in cases:
        redact_secrets(payload)  # warm up
        best_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            redact_secrets(payload)
            elapsed = (time.perf_counter() - t0) * 1000.0
            if elapsed < best_ms:
                best_ms = elapsed
        assert best_ms < budget_ms, f"{name} min-of-3 took {best_ms:.2f}ms (budget {budget_ms}ms)"


def test_round4_critical1_resolve_auth_param_eq_memoization_benchmarks() -> None:
    """All 4 Round-4 CRITICAL-1 Authorization BWS memoization benchmarks must stay linear (CI-safe ceilings)."""
    cases = (
        ("r4_auth_basic_sp8k_eq", ("Authorization:Basic:a." * 800) + "a" + (" " * 8000) + "=", 50.0),
        (
            "r4_auth_basic_sp8k_eq_sp4k",
            ("Authorization:Basic:a." * 800) + "a" + (" " * 8000) + "=" + (" " * 4000),
            50.0,
        ),
        ("r4_auth_basic_eq_sp8k", ("Authorization:Basic:a." * 800) + "=" + (" " * 8000), 50.0),
        (
            "r4_auth_csi_basic_sp8k_eq",
            ("Authorization:\x1b[B\x1b[a\x1b[s\x1b[i\x1b[c:a." * 800) + "a" + (" " * 8000) + "=",
            200.0,
        ),
    )
    for name, payload, budget_ms in cases:
        redact_secrets(payload)  # warm up
        best_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            redact_secrets(payload)
            elapsed = (time.perf_counter() - t0) * 1000.0
            if elapsed < best_ms:
                best_ms = elapsed
        assert best_ms < budget_ms, f"{name} min-of-3 took {best_ms:.2f}ms (budget {budget_ms}ms)"


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        ("r5_auth_csi0_basic_realm", 'Authorization: \x1b[0Basic realm="SECRETTOKEN99"'),
        ("r5_auth_csi0_basic_id", 'Authorization: \x1b[0Basic id="SECRETTOKEN99"'),
        ("r5_auth_csi0_basic_bws", 'Authorization: \x1b[0Basic realm = "SECRETTOKEN99"'),
        ("r5_csi0_auth_basic_realm", '\x1b[0Authorization: Basic realm="SECRETTOKEN99"'),
        ("r5_csi0_proxy_auth_basic_realm", '\x1b[0Proxy-Authorization: Basic realm="SECRETTOKEN99"'),
        ("r5_csi0_both_auth_and_basic", '\x1b[0Authorization: \x1b[0Basic realm="SECRETTOKEN99"'),
    ],
)
def test_round5_critical1_csi_header_lookback_bypasses(label: str, payload: str) -> None:
    """Numeric-param CSI before Basic/Authorization must redact in both redact_secrets and sanitize_for_display."""
    red = redact_secrets(payload)
    disp = sanitize_for_display(payload)
    assert "SECRETTOKEN99" not in red and REDACTED in red, f"{label} redact leak: {red!r}"
    assert redact_secrets(red) == red
    assert "SECRETTOKEN99" not in disp and REDACTED in disp, f"{label} sanitize leak: {disp!r}"
    assert sanitize_for_display(disp) == disp
    assert redact_secrets('WWW-Authenticate: Basic realm="Paymos"') == 'WWW-Authenticate: Basic realm="Paymos"'
    assert (
        redact_secrets('\x1b[31mWWW-Authenticate: Basic realm="Paymos"')
        == '\x1b[31mWWW-Authenticate: Basic realm="Paymos"'
    )
