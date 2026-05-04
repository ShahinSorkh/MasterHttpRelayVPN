"""Unit tests for relay_response classification + parsing."""

import json

from relay.relay_response import (
    ERROR_KIND_ADMIN,
    ERROR_KIND_AUTH,
    ERROR_KIND_DEPLOY,
    ERROR_KIND_QUOTA,
    ERROR_KIND_TRANSIENT,
    ERROR_KIND_UNKNOWN,
    classify_html_error_kind,
    classify_relay_error,
    classify_relay_error_kind,
    error_response,
    extract_apps_script_user_html,
    friendly_message_for_kind,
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


def test_classify_quota_persian_full():
    # Real Apps Script error from a fa-IR locale account hitting the daily cap.
    msg = "بیش از حد مجاز: طول نشانی urlfetch"
    assert classify_relay_error_kind(msg) == ERROR_KIND_QUOTA


def test_classify_quota_persian_alternate_form():
    msg = "از سرویس در طول یک روز بیش از حد مجاز استفاده شده است"
    assert classify_relay_error_kind(msg) == ERROR_KIND_QUOTA


def test_classify_persian_unrelated_word_not_quota():
    # A bare Persian word that isn't in a quota phrase shouldn't false-match.
    assert classify_relay_error_kind("سرویس") != ERROR_KIND_QUOTA


def test_classify_quota_html_platform_message():
    """Google's platform-level error page (returned when account quota
    is hit, not just URLFetch quota) is raw HTML, not the JSON envelope.
    The classifier must catch its quota markers when run on the body."""
    html = (
        "<!doctype html><html><head><title>Error</title></head>"
        "<body><h1>Quota exhausted for 'urlfetch'</h1>"
        "<p>You have exceeded the daily quota for this service.</p>"
        "</body></html>"
    )
    assert classify_relay_error_kind(html) == ERROR_KIND_QUOTA


def test_classify_quota_html_with_persian_in_html():
    """Same idea but the platform error page is localized."""
    html = (
        "<!doctype html><html><body>"
        "<p>بیش از حد مجاز: استفاده از سرویس در طول یک روز</p>"
        "</body></html>"
    )
    assert classify_relay_error_kind(html) == ERROR_KIND_QUOTA


# ── classify_html_error_kind (narrow patterns) ─────────────────────────

def test_html_classifier_quota_english():
    html = (
        "<!doctype html><html><body>"
        "<h1>Quota exhausted for 'urlfetch'</h1></body></html>"
    )
    assert classify_html_error_kind(html) == ERROR_KIND_QUOTA


def test_html_classifier_quota_persian():
    html = "<html><body><p>بیش از حد مجاز</p></body></html>"
    assert classify_html_error_kind(html) == ERROR_KIND_QUOTA


def test_html_classifier_doesnt_false_match_on_nav_chrome():
    """REGRESSION: the previous version reused the JSON-envelope
    classifier on raw HTML, so the bare token "deployment" — which
    appears in any Apps Script developer-console nav link — would
    misclassify a quota error page as DEPLOY. Verify a Google product
    page chrome that mentions deployment in a nav link does NOT get
    classified as DEPLOY when there's no real deploy error text."""
    html = (
        "<!doctype html><html><head>"
        "<meta name='chromevox' content-script='no'>"
        "<link rel='stylesheet' href='https://fonts.googleapis.com/icon?family=Material+Icons'>"
        "</head><body>"
        "<nav><a href='/deployments'>Deployments</a></nav>"
        "<script>const config = {scriptId: 'abc'};</script>"
        "</body></html>"
    )
    assert classify_html_error_kind(html) == ERROR_KIND_UNKNOWN


def test_html_classifier_auth():
    html = "<html><body>You need to authorize this script first.</body></html>"
    assert classify_html_error_kind(html) == ERROR_KIND_AUTH


def test_html_classifier_real_deploy_still_caught():
    """The narrow patterns still catch the real Apps Script deploy
    error string when it actually appears as content."""
    html = (
        "<html><body><p>Error code Not_Found — missing library version "
        "or a deployment version.</p></body></html>"
    )
    assert classify_html_error_kind(html) == ERROR_KIND_DEPLOY


# ── friendly_message_for_kind ──────────────────────────────────────────

def test_friendly_for_kind_quota():
    msg = friendly_message_for_kind(ERROR_KIND_QUOTA)
    assert "quota" in msg.lower()
    assert "Relay error from Apps Script: quota" not in msg, \
        "regression: must not pass the bare kind tag through the classifier"


def test_friendly_for_kind_deploy_regression():
    """REGRESSION: previously the call site used
    classify_relay_error("deploy"), and the friendly classifier's
    fallback emitted the literal string "Relay error from Apps Script:
    deploy" because no pattern matches the bare kind tag. Verify the
    new helper produces an actually-useful message."""
    msg = friendly_message_for_kind(ERROR_KIND_DEPLOY)
    assert msg != "Relay error from Apps Script: deploy"
    assert "deployment" in msg.lower() or "not_found" in msg.lower()


def test_friendly_for_kind_auth():
    msg = friendly_message_for_kind(ERROR_KIND_AUTH)
    assert "auth" in msg.lower() or "permission" in msg.lower()


def test_friendly_for_kind_unknown_passes_through():
    msg = friendly_message_for_kind("totally-unknown-kind")
    # Don't crash; produce *some* description so the user sees something.
    assert "totally-unknown-kind" in msg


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
    assert b"Content-Type: text/html; charset=utf-8" in raw
    assert b"503" in raw
    assert b"Backend down" in raw


def test_error_response_utf8_persian_content_length():
    """Regression: a Persian quota message used to send a Content-Length
    that was the *char count* of the body, not the byte count, causing
    truncation + browser falling back to Latin-1 → mojibake."""
    persian_message = "بیش از حد مجاز: طول نشانی urlfetch"
    raw = error_response(502, persian_message)
    # Split off the body and verify Content-Length matches its byte length.
    head, _, body = raw.partition(b"\r\n\r\n")
    headers = head.decode("ascii")
    cl_line = [l for l in headers.split("\r\n") if l.lower().startswith("content-length:")]
    assert cl_line, f"no Content-Length: {headers}"
    declared = int(cl_line[0].split(":", 1)[1].strip())
    assert declared == len(body), \
        f"Content-Length {declared} != actual body bytes {len(body)}"
    # And the body itself decodes back to UTF-8 cleanly with the Persian text intact.
    text = body.decode("utf-8")
    assert persian_message in text


def test_error_response_meta_charset_belt_and_braces():
    """Some browsers ignore the Content-Type charset; the meta tag is the
    fallback that ensures the body is rendered correctly anyway."""
    raw = error_response(502, "test")
    body = raw.split(b"\r\n\r\n", 1)[1]
    assert b"<meta charset='utf-8'>" in body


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


def test_extract_apps_script_user_html_preserves_persian():
    """Regression: the previous codecs.decode('unicode_escape') path
    re-encoded non-Latin-1 chars via Latin-1, producing the classic
    "Ø¨Û\\x8cØ´..." double-encoded mojibake. Real fa-IR users hit this
    every time their script returned a Persian quota error."""
    persian = "بیش از حد مجاز"
    # Build a payload that mirrors what Apps Script actually emits:
    #   goog.script.init("<json-string-of-json>", "", undefined)
    # The inner JSON document has userHtml containing the JSON envelope
    # with the Persian error. We wrap once with json.dumps to get the
    # JSON-string form (escapes \uXXXX where needed).
    inner_json = json.dumps({"e": persian})
    user_html_payload = json.dumps({"userHtml": inner_json})
    # The first arg of goog.script.init is the JSON-stringified version
    # of user_html_payload's serialized form.
    js_arg = json.dumps(user_html_payload)
    # Strip the surrounding quotes — what we slice out of the HTML is the
    # *contents* of the JS string literal, not the literal itself.
    encoded = js_arg[1:-1]
    wrapper = f'<html>...goog.script.init("{encoded}", "", undefined);...</html>'

    extracted = extract_apps_script_user_html(wrapper)
    assert extracted is not None
    # The extracted user HTML is the inner JSON envelope. Parse it and
    # check that Persian survived the round-trip.
    final = json.loads(extracted)
    assert final["e"] == persian, f"got {final['e']!r}, expected {persian!r}"
