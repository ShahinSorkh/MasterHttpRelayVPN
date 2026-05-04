"""Unit tests for relay_response classification + parsing."""

from relay.relay_response import (
    ERROR_KIND_ADMIN,
    ERROR_KIND_AUTH,
    ERROR_KIND_DEPLOY,
    ERROR_KIND_QUOTA,
    ERROR_KIND_TRANSIENT,
    ERROR_KIND_UNKNOWN,
    classify_relay_error,
    classify_relay_error_kind,
    error_response,
    extract_apps_script_user_html,
    load_relay_json,
    parse_relay_json,
    split_set_cookie,
)


# ── classify_relay_error_kind ────────────────────────────────────────────

def test_classify_quota_long_form():
    msg = "Service invoked too many times for one day: urlfetch."
    assert classify_relay_error_kind(msg) == ERROR_KIND_QUOTA


def test_classify_quota_bandwidth():
    assert classify_relay_error_kind("Bandwidth quota exceeded") == ERROR_KIND_QUOTA


def test_classify_quota_persian_localized():
    # Real Apps Script returns localized error text in some accounts.
    # The matcher is lowercased substring on English keywords; localized
    # text shouldn't accidentally classify as quota when it doesn't include
    # any of the English markers.
    assert classify_relay_error_kind("سرویس") != ERROR_KIND_QUOTA


def test_classify_auth():
    assert classify_relay_error_kind("Authorization is required to perform that action.") \
        == ERROR_KIND_AUTH
    assert classify_relay_error_kind("unauthorized") == ERROR_KIND_AUTH


def test_classify_deploy():
    assert classify_relay_error_kind("Error code Not_Found") == ERROR_KIND_DEPLOY


def test_classify_transient():
    assert classify_relay_error_kind("Server not available.") == ERROR_KIND_TRANSIENT


def test_classify_admin():
    assert classify_relay_error_kind("UrlFetch calls are not permitted by your admin") \
        == ERROR_KIND_ADMIN


def test_classify_unknown():
    assert classify_relay_error_kind("totally novel error message xyz") \
        == ERROR_KIND_UNKNOWN


def test_classify_empty():
    assert classify_relay_error_kind("") == ERROR_KIND_UNKNOWN
    assert classify_relay_error_kind(None) == ERROR_KIND_UNKNOWN  # type: ignore


# ── classify_relay_error friendly messages ───────────────────────────────

def test_friendly_quota_mentions_recovery():
    msg = classify_relay_error("Service invoked too many times")
    assert "quota" in msg.lower()
    # Must hint at the recovery path so user understands what to do.
    assert "script_id" in msg or "another" in msg.lower()


# ── error_response ───────────────────────────────────────────────────────

def test_error_response_structure():
    raw = error_response(503, "Backend down")
    assert raw.startswith(b"HTTP/1.1 503 Error\r\n")
    assert b"Content-Type: text/html" in raw
    assert b"503" in raw
    assert b"Backend down" in raw


# ── split_set_cookie ─────────────────────────────────────────────────────

def test_split_set_cookie_handles_expires_comma():
    blob = "a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT, b=2; Path=/"
    parts = split_set_cookie(blob)
    assert len(parts) == 2
    assert parts[0].startswith("a=1")
    assert parts[1].startswith("b=2")


def test_split_set_cookie_empty():
    assert split_set_cookie("") == []
    assert split_set_cookie(None) == []  # type: ignore


# ── load_relay_json ──────────────────────────────────────────────────────

def test_load_relay_json_plain():
    assert load_relay_json('{"s":200}') == {"s": 200}


def test_load_relay_json_garbage_returns_none():
    assert load_relay_json("not json at all") is None


def test_load_relay_json_recovers_partial():
    # Apps Script sometimes wraps JSON inside HTML; the loader should find
    # the embedded {} block.
    assert load_relay_json('<html>...{"s":200}...</html>') == {"s": 200}


# ── parse_relay_json ────────────────────────────────────────────────────

def test_parse_relay_json_oversize_returns_502():
    # Body bigger than max_body_bytes → 502 with helpful message.
    huge_body = "A" * 1024
    import base64
    raw = parse_relay_json(
        {"s": 200, "h": {}, "b": base64.b64encode(huge_body.encode()).decode()},
        max_body_bytes=10,
    )
    assert raw.startswith(b"HTTP/1.1 502 ")
    assert b"max_response_body_bytes" in raw


def test_parse_relay_json_normal():
    import base64
    raw = parse_relay_json(
        {"s": 200, "h": {"X-Test": "v"}, "b": base64.b64encode(b"hi").decode()},
        max_body_bytes=1000,
    )
    assert raw.startswith(b"HTTP/1.1 200 OK\r\n")
    assert b"X-Test: v\r\n" in raw
    assert raw.endswith(b"hi")


# ── extract_apps_script_user_html ───────────────────────────────────────

def test_extract_apps_script_user_html_absent():
    assert extract_apps_script_user_html("plain text") is None
