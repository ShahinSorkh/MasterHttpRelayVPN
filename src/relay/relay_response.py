"""
Apps Script relay response parsing.

Pure functions for decoding the JSON envelope returned by Code.gs and
reconstructing a standard HTTP response that the proxy can forward to
the client browser.

Public API
----------
parse_relay_response(body, max_body_bytes) -> bytes
    Top-level entry point: bytes → raw HTTP response bytes.

split_raw_response(raw) -> (status, headers, body)
    Parse a raw HTTP byte string into its parts.

error_response(status, message) -> bytes
    Build a minimal HTML error response.

classify_relay_error(raw) -> str
    Map a raw Apps Script error string to a human-readable explanation.
"""

import base64
import json
import logging
import re

log = logging.getLogger("Fronter")

__all__ = [
    "classify_relay_error",
    "classify_relay_error_kind",
    "classify_html_error_kind",
    "friendly_message_for_kind",
    "error_response",
    "split_raw_response",
    "split_set_cookie",
    "parse_relay_json",
    "extract_apps_script_user_html",
    "load_relay_json",
    "parse_relay_response",
    "ERROR_KIND_QUOTA",
    "ERROR_KIND_AUTH",
    "ERROR_KIND_DEPLOY",
    "ERROR_KIND_TRANSIENT",
    "ERROR_KIND_ADMIN",
    "ERROR_KIND_UNKNOWN",
]


# ── Apps Script error pattern tables ─────────────────────────────────────────
# Matched against the lower-cased ``e`` field returned by Code.gs.
# Sources:
#   • https://developers.google.com/apps-script/guides/support/troubleshooting
#   • https://developers.google.com/apps-script/guides/services/quotas

# "Service invoked too many times for one day: urlfetch."
# "Bandwidth quota exceeded"
# Persian (when the owning Google account locale is fa-IR):
#   "بیش از حد مجاز: طول نشانی urlfetch"
#   "از سرویس در طول یک روز بیش از حد مجاز استفاده شده است"
# Patterns are matched against the lowercased Apps Script error string. We
# avoid the bare token "urlfetch" because every UrlFetchApp.fetch error
# message contains it (e.g. "UrlFetch calls are not permitted by your
# admin" is an admin-policy error, not a quota one). Use the colon-
# prefixed form ": urlfetch" which only appears at the end of the
# documented daily-quota message in every locale Google ships.
_QUOTA_PATTERNS = (
    "service invoked too many times",
    "invoked too many times",
    "bandwidth quota exceeded",
    "too much upload bandwidth",
    "too much traffic",
    ": urlfetch.",
    ": urlfetch ",
    "rate limit",
    # Platform-level quota messages (raw HTML error pages from Google,
    # not the Apps Script JSON envelope). Phrased narrowly to avoid
    # false-positives in unrelated errors that happen to use "quota".
    "quota exhausted",
    "quota for 'urlfetch'",
    "quota exceeded",
    "daily limit",
    # Persian (Iranian users are the primary audience for this tool, so
    # localized quota messages are the common case, not the edge case).
    "بیش از حد",       # "more than allowed"
    "دفعات زیاد",      # "many times"
    "سرویس در طول یک روز",  # "service in one day"
)

# "Authorization is required to perform that action."
# "unauthorized"  (our own Code.gs response)
_AUTH_PATTERNS = (
    "authorization is required",
    "unauthorized",
    "not authorized",
    "permission denied",
    "access denied",
)

# "Error occurred due to a missing library version or a deployment version.
#  Error code Not_Found"
# "script id not found" / wrong Deployment ID
_DEPLOY_PATTERNS = (
    "error code not_found",
    "not_found",
    "deployment",
    "script id",
    "scriptid",
    "no script",
)

# "Server not available." / "Server error occurred, please try again."
_TRANSIENT_PATTERNS = (
    "server not available",
    "server error occurred",
    "please try again",
    "temporarily unavailable",
)

# "UrlFetch calls to <URL> are not permitted by your admin"
# "<Class> / Apiary.<Service> is disabled. Please contact your administrator"
_ADMIN_PATTERNS = (
    "not permitted by your admin",
    "contact your administrator",
    "disabled. please contact",
    "domain policy has disabled",
    "administrator to enable",
)


# ── Error classifier ──────────────────────────────────────────────────────────

# Stable category tags used by the relay router to decide retry / blacklist
# behavior. The friendly-string `classify_relay_error` is for log lines;
# `classify_relay_error_kind` is for routing decisions.
ERROR_KIND_QUOTA     = "quota"
ERROR_KIND_AUTH      = "auth"
ERROR_KIND_DEPLOY    = "deploy"
ERROR_KIND_TRANSIENT = "transient"
ERROR_KIND_ADMIN     = "admin"
ERROR_KIND_UNKNOWN   = "unknown"


# Stricter HTML-only patterns. A Google product page is ~50 KB of mostly
# nav chrome, links, fonts, accessibility metadata — most of the text is
# unrelated to any error. The JSON-envelope patterns above include loose
# substrings (`deployment`, `script id`, `no script`) that work fine in
# 50-character `{"e": "..."}` strings but false-match constantly in HTML.
# These are the long, distinctive phrases that only appear when the page
# is genuinely an Apps Script / platform error page.
_HTML_QUOTA_PATTERNS = (
    "service invoked too many times",
    "bandwidth quota exceeded",
    "quota exhausted",
    "quota for 'urlfetch'",
    "daily limit exceeded",
    "rate limit",
    # Persian — matches the localized platform error page.
    "بیش از حد",
    "دفعات زیاد",
    "سرویس در طول یک روز",
)
_HTML_AUTH_PATTERNS = (
    "authorization is required",
    "you need to authorize",
    "access denied",
    "permission denied",
    "needs your permission",
)
_HTML_DEPLOY_PATTERNS = (
    "error code not_found",
    "deployment not found",
    "deployment archived",
    "no deployment with",
    "missing library version",
)


def classify_html_error_kind(html: str) -> str:
    """Identify the error category from a raw Google/Apps-Script HTML page.

    Used when ``load_relay_json`` returns None — i.e. the response wasn't
    our JSON envelope but a platform error page. The patterns are stricter
    than ``classify_relay_error_kind`` because random product-page chrome
    contains short tokens like "deployment" that would false-match against
    the loose JSON-envelope patterns.

    Returns one of the ERROR_KIND_* constants. UNKNOWN means "this is HTML
    but we don't recognize a specific error pattern in it" — caller should
    surface a generic non-JSON-response error rather than guessing.
    """
    lower = (html or "").lower()
    if any(p in lower for p in _HTML_QUOTA_PATTERNS):
        return ERROR_KIND_QUOTA
    if any(p in lower for p in _HTML_AUTH_PATTERNS):
        return ERROR_KIND_AUTH
    if any(p in lower for p in _HTML_DEPLOY_PATTERNS):
        return ERROR_KIND_DEPLOY
    return ERROR_KIND_UNKNOWN


# Canonical example error strings per kind, fed to classify_relay_error()
# so the user sees the same friendly text regardless of whether the kind
# was detected from a JSON envelope or a raw HTML platform error page.
# Mapping a kind tag straight to friendly text *via the classifier* keeps
# the two paths consistent and lets the friendly text evolve in one place.
_KIND_CANONICAL_MESSAGES = {
    ERROR_KIND_QUOTA:     "Service invoked too many times for one day: urlfetch.",
    ERROR_KIND_AUTH:      "Authorization is required to perform that action.",
    ERROR_KIND_DEPLOY:    "Error code Not_Found",
    ERROR_KIND_TRANSIENT: "Server not available.",
    ERROR_KIND_ADMIN:     "UrlFetch calls are not permitted by your admin.",
}


def friendly_message_for_kind(kind: str) -> str:
    """Map a kind tag (e.g. ``"quota"``) to the same friendly message
    ``classify_relay_error`` would produce for that category.

    Use this when the routing layer has already classified an error
    (perhaps from a non-JSON HTML body) and just needs the matching
    user-facing text. Passing the bare kind tag to
    ``classify_relay_error`` directly produced bugs like
    "Relay error from Apps Script: deploy" because the classifier saw
    no patterns matching the tag word and fell through to its
    pass-through fallback.
    """
    canonical = _KIND_CANONICAL_MESSAGES.get(kind)
    if canonical is None:
        return f"Relay error from Apps Script: {kind}"
    return classify_relay_error(canonical)


def classify_relay_error_kind(raw: str) -> str:
    """Return a stable tag for an Apps Script error string.

    Mirrors the friendly-message classifier but returns a short routable
    label instead of human prose. Used by the relay layer to decide whether
    to (a) blacklist a SID until the next quota window, (b) brief-blacklist
    on transient errors, (c) abort retries on auth/deploy errors that won't
    resolve themselves, etc.
    """
    lower = (raw or "").lower()
    if any(p in lower for p in _QUOTA_PATTERNS):
        return ERROR_KIND_QUOTA
    if any(p in lower for p in _AUTH_PATTERNS):
        return ERROR_KIND_AUTH
    if any(p in lower for p in _DEPLOY_PATTERNS):
        return ERROR_KIND_DEPLOY
    if any(p in lower for p in _TRANSIENT_PATTERNS):
        return ERROR_KIND_TRANSIENT
    if any(p in lower for p in _ADMIN_PATTERNS):
        return ERROR_KIND_ADMIN
    return ERROR_KIND_UNKNOWN


def classify_relay_error(raw: str) -> str:
    """Return a human-readable explanation for a known Apps Script error.

    Covers every error category documented at:
    developers.google.com/apps-script/guides/support/troubleshooting
    """
    lower = raw.lower()

    if any(p in lower for p in _QUOTA_PATTERNS):
        return (
            "Apps Script quota exhausted. "
            "Either the 20,000 URL-fetch calls/day limit or the 100 MB/day "
            "bandwidth limit has been reached. "
            "Wait up to 24 hours for the quota to reset, or create a second "
            "Google account, deploy a fresh Apps Script there, and add its "
            "script_id to config.json."
        )

    if any(p in lower for p in _AUTH_PATTERNS):
        return (
            "Apps Script rejected the request (auth/permission error). "
            "Check: (1) AUTH_KEY in Code.gs matches 'auth_key' in config.json, "
            "(2) the deployment is set to 'Execute as: Me / Anyone can access', "
            "(3) you are using the Deployment ID (not the Script ID), "
            "(4) the owning Google account has authorised the script by running "
            "it manually at least once."
        )

    if any(p in lower for p in _DEPLOY_PATTERNS):
        return (
            "Apps Script deployment not found. "
            "Verify 'script_id' in config.json is the Deployment ID "
            "(not the Script ID), the deployment is active/not archived, "
            "and you re-created the deployment after editing Code.gs."
        )

    if any(p in lower for p in _TRANSIENT_PATTERNS):
        return (
            "Google Apps Script server is temporarily unavailable. "
            "This is a transient Google-side error — wait a moment and retry. "
            f"(raw: {raw})"
        )

    if any(p in lower for p in _ADMIN_PATTERNS):
        return (
            "Apps Script is blocked by a Google Workspace admin policy. "
            "Either the target URL is not on the admin's UrlFetch allowlist, "
            "or a Google service used by the script has been disabled by the "
            "domain administrator. Contact your Google Workspace admin. "
            f"(raw: {raw})"
        )

    # Unknown — strip the leading 'Exception: ' / 'Error: ' prefix that
    # Apps Script always prepends, so the message is shorter and cleaner.
    cleaned = re.sub(r'^(Exception|Error):\s*', '', raw, flags=re.IGNORECASE).strip()
    return f"Relay error from Apps Script: {cleaned or raw}"


# ── Low-level HTTP helpers ────────────────────────────────────────────────────

def error_response(status: int, message: str) -> bytes:
    """Build a minimal HTML error response.

    UTF-8 correctness: when ``message`` contains non-ASCII text (e.g. a
    Persian quota error from Apps Script), the encoded body is longer than
    the Python string. We compute Content-Length from the encoded *bytes*,
    not ``len(body)``, and we declare ``charset=utf-8`` so the browser
    decodes correctly instead of falling back to Latin-1 → mojibake.
    The HTML <meta> tag is a belt-and-braces backup for the rare browser
    that ignores Content-Type charset.
    """
    body_str = (
        "<!DOCTYPE html><html><head>"
        "<meta charset='utf-8'>"
        f"<title>{status}</title></head><body>"
        f"<h1>{status}</h1><p>{message}</p>"
        "</body></html>"
    )
    body_bytes = body_str.encode("utf-8")
    head = (
        f"HTTP/1.1 {status} Error\r\n"
        f"Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(body_bytes)}\r\n"
        f"\r\n"
    ).encode("ascii")
    return head + body_bytes


def split_raw_response(raw: bytes):
    """Split a raw HTTP response into ``(status, headers_dict, body)``."""
    if b"\r\n\r\n" not in raw:
        return 0, {}, raw
    header_section, body = raw.split(b"\r\n\r\n", 1)
    lines = header_section.split(b"\r\n")
    m = re.search(r"\d{3}", lines[0].decode(errors="replace"))
    status = int(m.group()) if m else 0
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if b":" in line:
            k, v = line.decode(errors="replace").split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


def split_set_cookie(blob: str) -> list[str]:
    """Split a Set-Cookie string that may contain multiple cookies.

    Apps Script sometimes joins multiple Set-Cookie values with ", ",
    which collides with the comma that legitimately appears inside the
    ``Expires`` attribute (e.g. "Expires=Wed, 21 Oct 2026 ..."). We split
    only on commas that are immediately followed by a cookie name=value
    pair, leaving date commas intact.
    """
    if not blob:
        return []
    parts = re.split(r",\s*(?=[A-Za-z0-9!#$%&'*+\-.^_`|~]+=)", blob)
    return [p.strip() for p in parts if p.strip()]


# ── JSON → HTTP response ─────────────────────────────────────────────────────

def parse_relay_json(data: dict, max_body_bytes: int) -> bytes:
    """Convert a parsed relay JSON dict to raw HTTP response bytes."""
    if "e" in data:
        raw_err = str(data["e"])
        friendly = classify_relay_error(raw_err)
        log.warning("Apps Script error — %s | raw: %s", friendly.split(".")[0], raw_err)
        return error_response(502, friendly)

    status = data.get("s", 200)
    resp_headers = data.get("h", {})
    resp_body = base64.b64decode(data.get("b", ""))
    if len(resp_body) > max_body_bytes:
        return error_response(
            502,
            f"Relay response exceeds cap ({max_body_bytes} bytes). "
            "Increase max_response_body_bytes if your system has enough RAM.",
        )

    status_text = {
        200: "OK", 206: "Partial Content",
        301: "Moved", 302: "Found", 304: "Not Modified",
        400: "Bad Request", 403: "Forbidden", 404: "Not Found",
        500: "Internal Server Error",
    }.get(status, "OK")
    result = f"HTTP/1.1 {status} {status_text}\r\n"

    skip = {"transfer-encoding", "connection", "keep-alive",
            "content-length", "content-encoding"}
    for k, v in resp_headers.items():
        if k.lower() in skip:
            continue
        # Apps Script returns multi-valued headers (e.g. Set-Cookie) as a
        # JavaScript array. Emit each value as its own header line.
        # A single string that holds multiple Set-Cookie values joined
        # with ", " also needs to be split, otherwise the browser sees
        # one malformed cookie and sites like x.com fail.
        values = v if isinstance(v, list) else [v]
        if k.lower() == "set-cookie":
            expanded: list[str] = []
            for item in values:
                expanded.extend(split_set_cookie(str(item)))
            values = expanded
        for val in values:
            result += f"{k}: {val}\r\n"
    result += f"Content-Length: {len(resp_body)}\r\n"
    result += "\r\n"
    return result.encode() + resp_body


def extract_apps_script_user_html(text: str) -> str | None:
    """Extract embedded user HTML from an Apps Script HTML-page response.

    Apps Script wraps the user payload in JS source like::

        goog.script.init("<JSON-string-encoded JSON document>", "", undefined)

    The first argument is itself a JSON string literal whose decoded value
    is *another* JSON document (the user payload). We use json.loads twice:
    once to undo the JS-string escapes (\\\", \\\\, \\uXXXX, ...), once to
    parse the inner payload.

    DO NOT use ``codecs.decode(encoded, "unicode_escape")`` here. When given
    a Python str input, that codec re-encodes via Latin-1 and then decodes,
    which corrupts any non-Latin-1 character (Persian, Cyrillic, CJK, etc.)
    into double-encoded mojibake. Real-world bug: a Persian quota error from
    Apps Script ("بیش از حد مجاز...") rendered as "Ø¨Û\\x8cØ´..." in browsers
    until this was fixed.
    """
    marker = 'goog.script.init("'
    start = text.find(marker)
    if start == -1:
        return None
    start += len(marker)
    end = text.find('", "", undefined', start)
    if end == -1:
        return None

    encoded = text[start:end]
    try:
        # Wrap with quotes so json.loads treats the slice as a JSON string
        # literal — that correctly handles every JS string escape that
        # Apps Script emits (\\", \\\\, \\n, \\t, \\uXXXX, ...).
        decoded = json.loads('"' + encoded + '"')
        payload = json.loads(decoded)
    except Exception:
        return None

    user_html = payload.get("userHtml")
    return user_html if isinstance(user_html, str) else None


def load_relay_json(text: str) -> dict | None:
    """Parse a relay JSON body, handling Apps Script HTML wrappers."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        wrapped = extract_apps_script_user_html(text)
        if wrapped:
            data = load_relay_json(wrapped)
            if data is not None:
                return data

        match = re.search(r'\{.*\}', text, re.DOTALL)
        if not match:
            return None
        try:
            data = json.loads(match.group())
        except json.JSONDecodeError:
            return None
        return data if isinstance(data, dict) else None


def parse_relay_response(body: bytes, max_body_bytes: int) -> bytes:
    """Parse a raw Apps Script response body into a raw HTTP response.

    ``body`` is the bytes returned over the TLS connection after stripping
    the outer HTTP/1.1 response headers. The function:

    1. Decodes the JSON envelope produced by Code.gs.
    2. Unpacks the nested status / headers / base64-body fields.
    3. Reconstructs a well-formed HTTP/1.1 response suitable for
       forwarding directly to the browser.
    """
    text = body.decode(errors="replace").strip()
    if not text:
        return error_response(502, "Empty response from relay")

    data = load_relay_json(text)
    if data is None:
        return error_response(502, f"No JSON: {text[:200]}")

    return parse_relay_json(data, max_body_bytes)
