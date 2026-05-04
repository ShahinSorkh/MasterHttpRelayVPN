"""Unit tests for ProxyServer LRS fairness logic."""

import time
from unittest import mock

# Build a ProxyServer with the smallest possible config — DomainFronter still
# gets initialized but we never call it for fairness tests, only the
# fairness-state methods are exercised.
def _make_proxy():
    from proxy.proxy_server import ProxyServer, _source_ip_ctx

    config = {
        "auth_key": "test-key-not-real-secret-12345",
        "script_id": "FAKE-DEPLOYMENT-ID",
        "google_ip": "127.0.0.1",
        "front_domain": "www.google.com",
        "listen_host": "127.0.0.1",
        "listen_port": 18085,
        "socks5_enabled": False,
        "verify_ssl": False,
    }
    # ProxyServer.__init__ also instantiates a DomainFronter and MITMCertManager.
    # MITMCertManager triggers RSA keygen on first run, which is slow + writes
    # disk artifacts — patch both to no-ops so unit tests stay fast.
    # MITMCertManager is imported *inside* ProxyServer.__init__, so we have to
    # patch it on its source module (proxy.mitm), not on the proxy.proxy_server
    # namespace where it's only resolved lazily.
    with mock.patch("proxy.proxy_server.DomainFronter") as df_mock, \
         mock.patch("proxy.mitm.MITMCertManager") as mitm_mock:
        df_mock.return_value = mock.MagicMock()
        mitm_mock.return_value = mock.MagicMock()
        proxy = ProxyServer(config)
    return proxy, _source_ip_ctx


# ── fairness disabled in single-user mode ──────────────────────────────

def test_lrs_returns_zero_when_no_source_ip():
    proxy, ctx = _make_proxy()
    ctx.set(None)
    assert proxy._apply_lrs_fairness() == 0.0


def test_lrs_returns_zero_for_single_active_ip():
    proxy, ctx = _make_proxy()
    ctx.set("192.168.1.10")
    # First request — only 1 active IP → no delay.
    assert proxy._apply_lrs_fairness() == 0.0
    assert proxy._lrs_active is False


# ── fairness engages on multi-IP ───────────────────────────────────────

def test_lrs_engages_with_two_distinct_ips():
    proxy, ctx = _make_proxy()
    # Pretend IP A makes a request first.
    ctx.set("192.168.1.10")
    proxy._apply_lrs_fairness()
    # Then IP B.
    ctx.set("192.168.1.20")
    proxy._apply_lrs_fairness()
    # A second IP within the window → fairness now active.
    assert proxy._lrs_active is True


def test_lrs_delays_monopolizer():
    """Verify the LRS algorithm imposes a real delay on a monopolizer.

    Algorithm: at 2× fair share you should see the max delay (200 ms).
    With 2 active IPs, fair share = total/2. If IP A made 30 requests and
    IP B made 1, A's count (30) is way above 1.5× fair share (1.5 * 15.5
    = 23.25), so A gets the maximum 200 ms cap.
    """
    proxy, ctx = _make_proxy()
    # Establish IP B as the second active IP (count = 1).
    ctx.set("192.168.1.20")
    proxy._apply_lrs_fairness()
    # Now hammer IP A.
    ctx.set("192.168.1.10")
    delays = []
    for _ in range(35):
        delays.append(proxy._apply_lrs_fairness())
    # The last few delays must be at the cap (200 ms = 0.2s).
    assert max(delays) >= 0.15, f"expected fairness delay near 200ms, got {max(delays)}"


# ── window pruning ─────────────────────────────────────────────────────

def test_lrs_prunes_old_timestamps():
    """Old timestamps outside the 60s window must drop out, so a
    long-quiet IP doesn't keep the fairness gate engaged forever."""
    proxy, ctx = _make_proxy()
    proxy._lrs_window_sec = 0.01  # tiny window for the test
    ctx.set("192.168.1.10")
    proxy._apply_lrs_fairness()
    ctx.set("192.168.1.20")
    proxy._apply_lrs_fairness()
    assert proxy._lrs_active is True
    # Sleep past the window, then a fresh request from one IP only — the
    # other IP's old entries should age out and the fairness state should
    # eventually disengage.
    time.sleep(0.05)
    ctx.set("192.168.1.10")
    # First request after pruning resets the active count to 1.
    proxy._apply_lrs_fairness()
    # The pruner only runs when the current IP's bucket is fresh (size 1),
    # which happens above. Now active should be 1, gate disengaged.
    assert proxy._lrs_active is False


# ── source IP extraction ───────────────────────────────────────────────

def test_extract_ip_from_ipv4_tuple():
    from proxy.proxy_server import _extract_ip_from_peername
    assert _extract_ip_from_peername(("192.168.1.42", 12345)) == "192.168.1.42"


def test_extract_ip_from_ipv6_tuple():
    from proxy.proxy_server import _extract_ip_from_peername
    # IPv6 peername is 4-tuple; we take the first element.
    assert _extract_ip_from_peername(("::1", 12345, 0, 0)) == "::1"


def test_extract_ip_from_unix_socket_returns_none():
    from proxy.proxy_server import _extract_ip_from_peername
    assert _extract_ip_from_peername("/tmp/sock") is None
    assert _extract_ip_from_peername(None) is None
