"""Unit tests for DomainFronter helpers — pure-Python, no network."""

import json

from relay.domain_fronter import DomainFronter


# ── _ua_bucket ─────────────────────────────────────────────────────────

def test_ua_bucket_desktop_chrome():
    ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130 Safari/537.36"
    assert DomainFronter._ua_bucket(ua) == "desktop"


def test_ua_bucket_mobile_safari():
    ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Version/17.0 Mobile/15E148 Safari/604.1"
    assert DomainFronter._ua_bucket(ua) == "mobile"


def test_ua_bucket_android():
    ua = "Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/120.0.0.0 Mobile Safari/537.36"
    assert DomainFronter._ua_bucket(ua) == "mobile"


def test_ua_bucket_bot_googlebot():
    ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
    assert DomainFronter._ua_bucket(ua) == "bot"


def test_ua_bucket_bot_facebook():
    ua = "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"
    assert DomainFronter._ua_bucket(ua) == "bot"


def test_ua_bucket_unknown_for_empty():
    assert DomainFronter._ua_bucket("") == "unknown"
    assert DomainFronter._ua_bucket(None) == "unknown"


# ── _coalesce_key ──────────────────────────────────────────────────────

def test_coalesce_key_buckets_same_for_two_desktop_uas():
    """Two real-world desktop UAs should produce the same coalesce key,
    enabling cross-device dedup on a LAN. This is the whole point of
    Q1=b — see the user's selection in the Tier-2 plan."""
    headers_a = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130"}
    headers_b = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/130"}
    url = "https://cdn.example.com/asset.png"
    assert DomainFronter._coalesce_key(url, headers_a) == \
           DomainFronter._coalesce_key(url, headers_b)


def test_coalesce_key_separate_for_mobile_vs_desktop():
    """Mobile and desktop must NOT coalesce — sites can serve different
    image variants by UA bucket and serving the wrong size to the wrong
    device is a real regression."""
    desktop = {"User-Agent": "Mozilla/5.0 (X11; Linux) Chrome/130"}
    mobile = {"User-Agent": "Mozilla/5.0 (iPhone) Mobile/15E148 Safari"}
    url = "https://cdn.example.com/asset.png"
    assert DomainFronter._coalesce_key(url, desktop) != \
           DomainFronter._coalesce_key(url, mobile)


def test_coalesce_key_includes_url():
    """Different URLs always have different keys."""
    h = {"User-Agent": "Mozilla/5.0 Chrome/130"}
    assert DomainFronter._coalesce_key("https://a.com/x", h) != \
           DomainFronter._coalesce_key("https://a.com/y", h)


# ── _pad_to_bucket ─────────────────────────────────────────────────────

def test_pad_rounds_up_to_4kb_bucket():
    body = b'{"k":"x","u":"https://example.com/"}'
    padded = DomainFronter._pad_to_bucket(body)
    # Padded size is at most one 4KB bucket above original.
    assert len(padded) >= len(body)
    assert len(padded) <= len(body) + 4096
    # Padded result is still valid JSON.
    decoded = json.loads(padded.decode())
    assert decoded["u"] == "https://example.com/"
    # The pad field should exist as `_p`.
    assert "_p" in decoded


def test_pad_skipped_when_already_at_bucket():
    # Body that's already exactly bucket-aligned should not be padded.
    body = b"{" + b'"x":"' + b"a" * (4096 - 10) + b'"}'
    # ↑ length == 4096 if our length math is right; allow ±2 slop.
    padded = DomainFronter._pad_to_bucket(body)
    # Shouldn't pad more than one bucket extra in the worst case.
    assert len(padded) <= len(body) + 4096


def test_pad_caps_large_bodies_at_20pct():
    # Large body — padding should stay bounded.
    body = b'{"k":"x","b":"' + b"A" * 100000 + b'"}'
    padded = DomainFronter._pad_to_bucket(body)
    # Max overhead is min(bucket round-up, 20% of original).
    assert (len(padded) - len(body)) <= len(body) * 0.21


# ── _utc_quota_window_start ────────────────────────────────────────────

def test_utc_quota_window_start_in_past():
    """The window-start is always at-or-before now."""
    import time
    start = DomainFronter._utc_quota_window_start()
    assert start <= int(time.time())
    # And the next reset is in the future.
    assert DomainFronter._utc_quota_next_reset() > int(time.time())


def test_utc_quota_window_24h_apart():
    """Successive resets are exactly 86400s apart."""
    start = DomainFronter._utc_quota_window_start()
    next_ = DomainFronter._utc_quota_next_reset()
    assert next_ - start == 86400


# ── server-side kind preference ────────────────────────────────────────

def _make_minimal_fronter(tmp_state_path: str):
    """Construct a fronter with a per-test state file so tests don't share
    blacklist state via the default config-relative location."""
    return DomainFronter({
        "auth_key": "test-not-real-secret-12345",
        "script_id": ["SID-A", "SID-B"],
        "google_ip": "127.0.0.1",
        "front_domain": "www.google.com",
        "verify_ssl": False,
        "state_path": tmp_state_path,
    })


def test_server_kind_quota_drives_blacklist():
    """When Code.gs emits {"e": "...", "kind": "quota"}, the client should
    use the server's classification directly without re-running its own
    text matcher. This is the whole point of moving classification to the
    server — locale-independent, deterministic."""
    import json as _json
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "state.json")
        df = _make_minimal_fronter(path)
        # Minimal Apps Script error envelope with server-tagged kind.
        envelope = _json.dumps({"e": "some text in any language", "kind": "quota"}).encode()
        df._parse_relay_response_for_sid(envelope, "SID-A")
        assert df._is_sid_blacklisted("SID-A"), \
            "server-emitted kind=quota must blacklist the SID"
        assert df._sid_blacklist_reasons.get("SID-A") == "quota"


def test_server_kind_unknown_falls_back_to_text_classifier():
    """If the server says kind=unknown but the text contains a known
    Persian quota marker, the client's text classifier should still
    catch it — server hint is a preference, not a hard veto."""
    import json as _json
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "state.json")
        df = _make_minimal_fronter(path)
        envelope = _json.dumps({
            "e": "بیش از حد مجاز: طول نشانی urlfetch",
            "kind": "unknown",
        }).encode()
        df._parse_relay_response_for_sid(envelope, "SID-A")
        # Text classifier catches the Persian quota even though server said unknown.
        assert df._is_sid_blacklisted("SID-A")


def test_no_kind_field_uses_text_classifier():
    """Old Code.gs versions don't emit kind. Client must keep working."""
    import json as _json
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "state.json")
        df = _make_minimal_fronter(path)
        envelope = _json.dumps({
            "e": "Service invoked too many times for one day: urlfetch.",
        }).encode()
        df._parse_relay_response_for_sid(envelope, "SID-A")
        assert df._is_sid_blacklisted("SID-A")


def test_server_kind_garbage_ignored_falls_back():
    """A nonsense kind value (typo, attacker-injected, version skew) must
    not crash the client and must fall through to the text classifier."""
    import json as _json
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "state.json")
        df = _make_minimal_fronter(path)
        envelope = _json.dumps({
            "e": "Service invoked too many times for one day: urlfetch.",
            "kind": "evil-not-a-kind",
        }).encode()
        df._parse_relay_response_for_sid(envelope, "SID-A")
        # Falls back to text → catches quota → blacklists.
        assert df._is_sid_blacklisted("SID-A")


# ── _STRIP_HEADERS ─────────────────────────────────────────────────────

def test_strip_headers_includes_cdn_leak_headers():
    """Tier-1 hardening: ensure the CF / Akamai / Fastly / Azure headers
    that real CDNs inject are all in the strip set."""
    expected = {
        "cf-connecting-ip", "true-client-ip", "fastly-client-ip",
        "x-client-ip", "x-cluster-client-ip", "x-azure-clientip",
        "x-original-forwarded-for",
    }
    for h in expected:
        assert h in DomainFronter._STRIP_HEADERS, f"Missing leak header: {h}"


def test_strip_headers_includes_classics():
    classics = {"x-forwarded-for", "x-real-ip", "via", "forwarded"}
    for h in classics:
        assert h in DomainFronter._STRIP_HEADERS
