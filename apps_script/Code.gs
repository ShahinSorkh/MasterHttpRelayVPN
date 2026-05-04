/**
 * MasterHttpRelay — Google Apps Script
 *
 * DEPLOYMENT:
 *   1. Go to https://script.google.com → New project
 *   2. Delete the default code, paste THIS entire file
 *   3. Click Deploy → New deployment
 *   4. Type: Web app  |  Execute as: Me  |  Who has access: Anyone
 *   5. Copy the Deployment ID into config.json as "script_id"
 *
 * CHANGE THE AUTH KEY BELOW TO YOUR OWN SECRET!
 */

const AUTH_KEY = "CHANGE_ME_TO_A_STRONG_SECRET";

// Server-side limits. The Apps Script platform itself imposes harder
// caps (50 MB per fetched response, ~50 MB request body); these limits
// fail-fast at the relay layer before quota is consumed by an obviously
// malformed request. MAX_BATCH_SIZE matches the client's BATCH_MAX so a
// well-behaved client never trips the cap.
const MAX_BATCH_SIZE = 64;
const MAX_BODY_BYTES = 50 * 1024 * 1024;          // 50 MiB decoded
const MAX_BODY_B64_BYTES = (MAX_BODY_BYTES * 4) / 3;  // ≈ encoded ceiling

// Headers that must NEVER be forwarded upstream. This list is the actual
// security boundary: anyone holding AUTH_KEY can hit this script directly,
// bypassing the Python client's identical strip set entirely. So the
// hardening lives here, not just on the client. Keep parity with the
// client's _STRIP_HEADERS in src/relay/domain_fronter.py.
const SKIP_HEADERS = {
  // Hop-by-hop / proxy-control headers
  host: 1, connection: 1, "content-length": 1,
  "transfer-encoding": 1, "proxy-connection": 1, "proxy-authorization": 1,
  "priority": 1, te: 1,
  // Standard RFC 7239 / nginx leak vectors
  "x-forwarded-for": 1, "x-forwarded-host": 1, "x-forwarded-proto": 1,
  "x-forwarded-port": 1, "x-real-ip": 1, "x-original-forwarded-for": 1,
  "forwarded": 1, "via": 1,
  // CDN-injected client IP headers (Cloudflare, Akamai, Fastly, Azure, etc.)
  "cf-connecting-ip": 1, "cf-connecting-ipv6": 1, "cf-pseudo-ipv4": 1,
  "true-client-ip": 1, "fastly-client-ip": 1,
  "x-client-ip": 1, "x-cluster-client-ip": 1,
  "x-azure-clientip": 1, "x-azure-socketip": 1,
  "x-original-host": 1,
};

// If fetchAll fails, only retry methods that are safe to replay.
const SAFE_REPLAY_METHODS = { GET: 1, HEAD: 1, OPTIONS: 1 };


// ── Constant-time auth-key comparison ──────────────────────────────────
// Plain `===` short-circuits on the first mismatched character, leaking
// information about the secret via response timing. Apps Script's network
// + scheduler jitter makes a real timing attack hard, but the cost of
// fixing it is six lines of XOR-fold and matches what we'd expect of any
// secret comparison.
function constantTimeEquals(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}


// ── Error classifier (server side) ─────────────────────────────────────
// Tag errors with a stable `kind` so the Python client doesn't have to
// match locale-specific text patterns. Older clients that don't read
// `kind` continue to work with the existing `e` field unchanged.
function classifyErrorKind(rawMsg) {
  var lower = String(rawMsg || "").toLowerCase();

  // Quota — English + Persian, including the platform-level error page
  // phrasing that surfaces when the account-wide cap is hit.
  if (
    lower.indexOf("service invoked too many times") !== -1 ||
    lower.indexOf("invoked too many times") !== -1 ||
    lower.indexOf("bandwidth quota exceeded") !== -1 ||
    lower.indexOf("quota exhausted") !== -1 ||
    lower.indexOf("quota for 'urlfetch'") !== -1 ||
    lower.indexOf("quota exceeded") !== -1 ||
    lower.indexOf(": urlfetch.") !== -1 ||
    lower.indexOf("daily limit") !== -1 ||
    lower.indexOf("rate limit") !== -1 ||
    lower.indexOf("بیش از حد") !== -1 ||
    lower.indexOf("دفعات زیاد") !== -1 ||
    lower.indexOf("سرویس در طول یک روز") !== -1
  ) {
    return "quota";
  }
  if (
    lower.indexOf("authorization is required") !== -1 ||
    lower.indexOf("not authorized") !== -1 ||
    lower.indexOf("permission denied") !== -1 ||
    lower.indexOf("access denied") !== -1 ||
    lower === "unauthorized"
  ) {
    return "auth";
  }
  if (
    lower.indexOf("error code not_found") !== -1 ||
    lower.indexOf("deployment not found") !== -1 ||
    lower.indexOf("missing library version") !== -1
  ) {
    return "deploy";
  }
  if (
    lower.indexOf("not permitted by your admin") !== -1 ||
    lower.indexOf("disabled. please contact") !== -1 ||
    lower.indexOf("contact your administrator") !== -1
  ) {
    return "admin";
  }
  if (
    lower.indexOf("server not available") !== -1 ||
    lower.indexOf("server error occurred") !== -1 ||
    lower.indexOf("temporarily unavailable") !== -1
  ) {
    return "transient";
  }
  return "unknown";
}


// ── SSRF guard ─────────────────────────────────────────────────────────
// UrlFetchApp itself blocks RFC1918 in most cases, but explicit rejection
// at the relay layer fails the request before consuming a quota call and
// gives the client a clean error instead of a generic UrlFetch failure.
// Note: only IP literals are checked — hostnames that resolve to private
// addresses still rely on UrlFetchApp's internal block.
function isPrivateOrLoopbackUrl(url) {
  var match = url.match(/^https?:\/\/([^\/:?#]+)/i);
  if (!match) return false;
  var host = match[1].toLowerCase();
  // IPv4 literal patterns
  if (/^127\./.test(host)) return true;
  if (/^10\./.test(host)) return true;
  if (/^192\.168\./.test(host)) return true;
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(host)) return true;
  if (/^169\.254\./.test(host)) return true;
  if (/^0\./.test(host)) return true;
  if (host === "localhost") return true;
  // IPv6 literals (always in brackets in URLs)
  if (host === "[::1]" || host === "[::]") return true;
  if (host.indexOf("[fe80:") === 0) return true;          // link-local
  if (host.indexOf("[fc") === 0 || host.indexOf("[fd") === 0) return true;  // ULA
  return false;
}

function _validateUrl(url) {
  if (!url || typeof url !== "string" || !url.match(/^https?:\/\//i)) {
    return "bad url";
  }
  if (isPrivateOrLoopbackUrl(url)) {
    return "private or loopback URL refused";
  }
  return null;
}

function _validateBodySize(req) {
  if (req && typeof req.b === "string" && req.b.length > MAX_BODY_B64_BYTES) {
    return "body too large";
  }
  return null;
}


// ── Entry points ───────────────────────────────────────────────────────

function doPost(e) {
  try {
    var req = JSON.parse(e.postData.contents);
    if (!constantTimeEquals(req.k, AUTH_KEY)) {
      return _json({ e: "unauthorized", kind: "auth" });
    }

    // Batch mode: { k, q: [...] }
    if (Array.isArray(req.q)) {
      if (req.q.length > MAX_BATCH_SIZE) {
        return _json({
          e: "batch too large (max " + MAX_BATCH_SIZE + ")",
          kind: "unknown",
        });
      }
      return _doBatch(req.q);
    }

    // Single mode
    return _doSingle(req);
  } catch (err) {
    var msg = String(err);
    return _json({ e: msg, kind: classifyErrorKind(msg) });
  }
}

function _doSingle(req) {
  var urlErr = _validateUrl(req.u);
  if (urlErr) return _json({ e: urlErr, kind: "unknown" });
  var bodyErr = _validateBodySize(req);
  if (bodyErr) return _json({ e: bodyErr, kind: "unknown" });

  try {
    var opts = _buildOpts(req);
    var resp = UrlFetchApp.fetch(req.u, opts);
    return _json({
      s: resp.getResponseCode(),
      h: _respHeaders(resp),
      b: Utilities.base64Encode(resp.getContent()),
    });
  } catch (err) {
    var msg = String(err);
    return _json({ e: msg, kind: classifyErrorKind(msg) });
  }
}

function _doBatch(items) {
  var fetchArgs = [];
  var fetchIndex = [];
  var fetchMethods = [];
  var errorMap = {};
  var errorKindMap = {};

  for (var i = 0; i < items.length; i++) {
    var item = items[i];
    if (!item || typeof item !== "object") {
      errorMap[i] = "bad item";
      errorKindMap[i] = "unknown";
      continue;
    }
    var urlErr = _validateUrl(item.u);
    if (urlErr) {
      errorMap[i] = urlErr;
      errorKindMap[i] = "unknown";
      continue;
    }
    var bodyErr = _validateBodySize(item);
    if (bodyErr) {
      errorMap[i] = bodyErr;
      errorKindMap[i] = "unknown";
      continue;
    }
    try {
      var opts = _buildOpts(item);
      opts.url = item.u;
      fetchArgs.push(opts);
      fetchIndex.push(i);
      fetchMethods.push(String(item.m || "GET").toUpperCase());
    } catch (err) {
      errorMap[i] = String(err);
      errorKindMap[i] = classifyErrorKind(String(err));
    }
  }

  // fetchAll() processes all requests in parallel inside Google
  var responses = [];
  if (fetchArgs.length > 0) {
    try {
      responses = UrlFetchApp.fetchAll(fetchArgs);
    } catch (err) {
      // If fetchAll fails as a whole, degrade to per-item fetch so one bad
      // request does not poison the full batch.
      responses = [];
      for (var j = 0; j < fetchArgs.length; j++) {
        try {
          if (!SAFE_REPLAY_METHODS[fetchMethods[j]]) {
            errorMap[fetchIndex[j]] = "batch fetchAll failed; unsafe method not replayed";
            errorKindMap[fetchIndex[j]] = "transient";
            responses[j] = null;
            continue;
          }
          var fallbackReq = fetchArgs[j];
          var fallbackUrl = fallbackReq.url;
          var fallbackOpts = {};
          for (var key in fallbackReq) {
            if (Object.prototype.hasOwnProperty.call(fallbackReq, key) && key !== "url") {
              fallbackOpts[key] = fallbackReq[key];
            }
          }
          responses[j] = UrlFetchApp.fetch(fallbackUrl, fallbackOpts);
        } catch (singleErr) {
          var sMsg = String(singleErr);
          errorMap[fetchIndex[j]] = sMsg;
          errorKindMap[fetchIndex[j]] = classifyErrorKind(sMsg);
          responses[j] = null;
        }
      }
    }
  }

  var results = [];
  var rIdx = 0;
  for (var i = 0; i < items.length; i++) {
    if (Object.prototype.hasOwnProperty.call(errorMap, i)) {
      results.push({ e: errorMap[i], kind: errorKindMap[i] || "unknown" });
    } else {
      var resp = responses[rIdx++];
      if (!resp) {
        results.push({ e: "fetch failed", kind: "transient" });
      } else {
        results.push({
          s: resp.getResponseCode(),
          h: _respHeaders(resp),
          b: Utilities.base64Encode(resp.getContent()),
        });
      }
    }
  }
  return _json({ q: results });
}

function _buildOpts(req) {
  var opts = {
    method: (req.m || "GET").toLowerCase(),
    muteHttpExceptions: true,
    followRedirects: req.r !== false,
    validateHttpsCertificates: true,
    escaping: false,
  };
  if (req.h && typeof req.h === "object") {
    var headers = {};
    for (var k in req.h) {
      if (req.h.hasOwnProperty(k) && !SKIP_HEADERS[k.toLowerCase()]) {
        headers[k] = req.h[k];
      }
    }
    opts.headers = headers;
  }
  if (req.b) {
    opts.payload = Utilities.base64Decode(req.b);
    // Default to application/octet-stream when the client didn't supply
    // a Content-Type. Many origins reject POST without a Content-Type
    // (returning 400 / 415) even though the spec allows it.
    opts.contentType = req.ct || "application/octet-stream";
  }
  return opts;
}

function _respHeaders(resp) {
  try {
    if (typeof resp.getAllHeaders === "function") {
      return resp.getAllHeaders();
    }
  } catch (err) {}
  return resp.getHeaders();
}

function doGet(e) {
  return HtmlService.createHtmlOutput(
    "<!DOCTYPE html><html><head><title>My App</title></head>" +
      '<body style="font-family:sans-serif;max-width:600px;margin:40px auto">' +
      "<h1>Welcome</h1><p>This application is running normally.</p>" +
      "</body></html>"
  );
}

function _json(obj) {
  // HtmlService responses can stay on script.google.com for /dev, while
  // ContentService commonly bounces through script.googleusercontent.com.
  // The Python client extracts the JSON payload from the body either way.
  return HtmlService.createHtmlOutput(JSON.stringify(obj)).setXFrameOptionsMode(
    HtmlService.XFrameOptionsMode.ALLOWALL
  );
}
