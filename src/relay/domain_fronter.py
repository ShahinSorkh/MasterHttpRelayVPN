"""
Apps Script relay engine.

Domain fronting via Google Apps Script: POST JSON to script.google.com
(fronted through www.google.com). Apps Script fetches the target URL and
returns the response.

  relay()   — JSON-based HTTP relay through Apps Script
"""

import asyncio
import base64
import codecs
import datetime
import hashlib
import json
import logging
import os
import random
import re
import socket
import ssl
import statistics
import tempfile
import time
from collections import OrderedDict
from urllib.parse import urlparse

try:
    import certifi
except Exception:  # optional dependency fallback
    certifi = None

from core import codec
from core.constants import (
    BATCH_MAX,
    BATCH_WINDOW_MACRO,
    BATCH_WINDOW_MICRO,
    CONN_TTL,
    MAX_RESPONSE_BODY_BYTES,
    POOL_MAX,
    POOL_MIN_IDLE,
    RELAY_TIMEOUT,
    SCRIPT_BLACKLIST_TTL,
    SEMAPHORE_MAX,
    STATEFUL_HEADER_NAMES,
    STATIC_EXTS,
    STATS_LOG_INTERVAL,
    STATS_LOG_TOP_N,
    TLS_CONNECT_TIMEOUT,
    WARM_POOL_COUNT,
)
from .fronting_support import (
    HostStat,
    build_sni_pool,
    format_bytes_human,
    format_elapsed_short,
    parse_content_range,
    progress_line,
    render_progress_bar,
    spool_read,
    spool_write,
    validate_range_response,
)
from .relay_response import (
    ERROR_KIND_AUTH,
    ERROR_KIND_DEPLOY,
    ERROR_KIND_QUOTA,
    ERROR_KIND_UNKNOWN,
    classify_html_error_kind,
    classify_relay_error,
    classify_relay_error_kind,
    error_response,
    extract_apps_script_user_html,
    friendly_message_for_kind,
    load_relay_json,
    parse_relay_json,
    parse_relay_response,
    split_raw_response,
    split_set_cookie,
)
from .http_reader import read_http_response

log = logging.getLogger("Fronter")


class DomainFronter:
    _STATIC_EXTS = STATIC_EXTS
    _H2_FAILURE_COOLDOWN = 60.0
    _H2_FAILURE_THRESHOLD = 3
    _DOWNLOAD_STREAM_COOLDOWN = 300.0
    # Coalesce-key components other than the URL. The user-agent is *not*
    # included verbatim — see `_ua_bucket` below — because keeping the full
    # UA prevents two devices on the same LAN from sharing a single fetched
    # response (every device has a unique UA). Bucketing into mobile/desktop
    # /bot retains coarse personalization while enabling cross-device hits.
    _COALESCE_VARY_HEADERS = (
        "accept",
        "accept-language",
        "sec-fetch-dest",
        "sec-fetch-mode",
        "sec-fetch-site",
    )
    _SAFE_RETRY_METHODS = {"GET", "HEAD", "OPTIONS"}

    # Mobile UA fragments (lowercased, substring match). Order doesn't matter.
    _UA_MOBILE_FRAGMENTS = (
        "mobile", "android", "iphone", "ipad", "ipod",
        "blackberry", "windows phone", "opera mini", "opera mobi",
    )
    # Bot UA fragments — kept separate so we never serve a coalesced
    # human response to a crawler (the crawler's expected UA-keyed
    # response shape often differs).
    _UA_BOT_FRAGMENTS = (
        "bot", "spider", "crawler", "crawl", "slurp",
        "facebookexternalhit", "preview", "headless",
    )

    @classmethod
    def _ua_bucket(cls, user_agent: str | None) -> str:
        """Reduce a User-Agent string to mobile / desktop / bot.

        Used for cross-device request coalescing: two browsers in the same
        bucket can share a fetched response, but a desktop request never
        gets served from a mobile-coalesced fetch (and vice versa). This
        is a pragmatic 50% saving — most sites don't actually vary on UA
        for assets, but the ones that do (e.g. mobile image variants) at
        least get the right size class.
        """
        if not user_agent:
            return "unknown"
        ua = str(user_agent).lower()
        if any(frag in ua for frag in cls._UA_BOT_FRAGMENTS):
            return "bot"
        if any(frag in ua for frag in cls._UA_MOBILE_FRAGMENTS):
            return "mobile"
        return "desktop"

    def __init__(self, config: dict):
        self.connect_host = config.get("google_ip", "216.239.38.120")
        self.sni_host = config.get("front_domain", "www.google.com")
        # SNI rotation pool — rotated per new outbound TLS connection so
        # DPI systems can't fingerprint traffic as "always one SNI".
        self._sni_hosts = build_sni_pool(
            self.sni_host, config.get("front_domains"),
        )
        self._sni_idx = 0
        self._sni_probe_task: asyncio.Task | None = None
        self.http_host = "script.google.com"
        # Multi-script round-robin for higher throughput
        script = config.get("script_ids") or config.get("script_id")
        raw_ids = script if isinstance(script, list) else [script]
        # Filter None / empty entries so downstream code can rely on str typing.
        # main.py validates presence on startup, but defending here lets the
        # class be safely constructed in tests / setup wizard contexts too.
        self._script_ids: list[str] = [str(s) for s in raw_ids if s]
        if not self._script_ids:
            raise ValueError(
                "DomainFronter requires at least one non-empty script_id; "
                "got %r" % (script,)
            )
        self._script_idx = 0
        self.script_id = self._script_ids[0]  # backward compat / logging
        self._dev_available = False  # True if /dev endpoint works (no redirect, ~400ms faster)

        # Simple execution monitor: log total consumed Apps Script executions.
        # Per-script counters drive the quota-aware rotation in _next_script_id.
        # The 80%-of-20k threshold flips a script into "soft-warned" mode so
        # picker prefers others while keeping it eligible.
        self._execution_report_interval = 5.0
        self._exec_total = 0
        self._exec_per_sid: dict[str, int] = {}
        self._exec_warned: set[str] = set()
        self._execution_task: asyncio.Task | None = None
        self._decoy_task: asyncio.Task | None = None
        # Last real (non-decoy) request timestamp drives the decoy loop's
        # idle detection — we only send decoys when the user is genuinely
        # idle, so we don't waste bandwidth or pollute real-traffic timing.
        self._last_real_request_at = time.time()
        # Daily quota soft-warn threshold (80% of the documented 20k cap).
        self._daily_quota_limit = 20000
        self._daily_quota_warn_at = int(self._daily_quota_limit * 0.8)
        # When the UTC-aligned reset fires we zero per-SID counters.
        self._exec_window_started_at = self._utc_quota_window_start()

        # ── State persistence (Tier 5) ───────────────────────────────
        # Path resolution: explicit "state_path" config wins; otherwise
        # default to <config_dir>/relay_state.json — same dir as config.json
        # so users see one cohesive set of files for this proxy.
        configured_state = config.get("state_path")
        if configured_state:
            self._state_path = str(configured_state)
        else:
            cfg_dir = os.path.dirname(os.path.abspath(
                config.get("_config_path") or "config.json"
            ))
            self._state_path = os.path.join(cfg_dir, "relay_state.json")
        self._state_lock = asyncio.Lock()
        self._state_persist_task: asyncio.Task | None = None
        self._state_persist_interval = 30.0
        self._state_dirty = False

        # Fan-out parallel relay: fire N Apps Script instances concurrently,
        # keep the first successful response, cancel the rest. Script IDs
        # that fail or time out get blacklisted for SCRIPT_BLACKLIST_TTL so
        # a single slow container stops poisoning tail latency.
        try:
            self._parallel_relay = int(config.get("parallel_relay", 1))
        except (TypeError, ValueError):
            self._parallel_relay = 1
        self._parallel_relay = max(1, min(self._parallel_relay,
                                          len(self._script_ids)))
        self._sid_blacklist: dict[str, float] = {}
        # Reason tag per blacklisted SID — drives whether quota-exhausted IDs
        # are held until the next UTC reset window or only briefly.
        self._sid_blacklist_reasons: dict[str, str] = {}
        self._blacklist_ttl = SCRIPT_BLACKLIST_TTL

        # Load persisted state now — must happen after _exec_per_sid AND
        # _sid_blacklist are initialized, but before any relay() call uses
        # them. The persist loop itself starts later in _warm_pool.
        self._load_state()

        # Per-host stats (requests, cache hits, bytes, cumulative latency).
        self._per_site: dict[str, HostStat] = {}
        self._stats_task: asyncio.Task | None = None

        self.auth_key = config.get("auth_key", "")
        self.verify_ssl = config.get("verify_ssl", True)
        self._relay_timeout = self._cfg_float(
            config, "relay_timeout", RELAY_TIMEOUT, minimum=1.0,
        )
        self._tls_connect_timeout = self._cfg_float(
            config, "tls_connect_timeout", TLS_CONNECT_TIMEOUT, minimum=1.0,
        )
        self._sni_probe_timeout = min(self._tls_connect_timeout, 4.0)
        self._max_response_body_bytes = self._cfg_int(
            config, "max_response_body_bytes", MAX_RESPONSE_BODY_BYTES,
            minimum=1024,
        )

        # Connection pool — TTL-based, pre-warmed, with concurrency control
        self._pool: list[tuple[asyncio.StreamReader, asyncio.StreamWriter, float]] = []
        self._pool_lock = asyncio.Lock()
        self._pool_max = POOL_MAX
        self._conn_ttl = CONN_TTL
        self._semaphore = asyncio.Semaphore(SEMAPHORE_MAX)
        self._warmed = False
        self._refilling = False
        self._pool_min_idle = POOL_MIN_IDLE
        self._maintenance_task: asyncio.Task | None = None
        self._keepalive_task: asyncio.Task | None = None
        self._warm_task: asyncio.Task | None = None
        self._bg_tasks: set[asyncio.Task] = set()
        # Set by _do_warm() when the initial TLS connection batch is open.
        # The very first relay() call awaits this (with a short timeout) so it
        # never dispatches a request onto a completely cold pool.
        self._pool_ready = asyncio.Event()

        # Batch collector for grouping concurrent relay() calls
        self._batch_lock = asyncio.Lock()
        self._batch_pending: list[tuple[dict, asyncio.Future]] = []
        self._batch_task: asyncio.Task | None = None
        self._batch_window_micro = BATCH_WINDOW_MICRO
        self._batch_window_macro = BATCH_WINDOW_MACRO
        self._batch_max = BATCH_MAX
        self._batch_enabled = True
        self._batch_disabled_at = 0.0
        self._batch_cooldown = 60

        # Request coalescing — dedup concurrent identical GETs
        self._coalesce: dict[str, list[asyncio.Future]] = {}
        self._h2_failure_streak = 0
        self._h2_disabled_until = 0.0
        self._stream_download_disabled_until: dict[str, float] = {}

        # HTTP/2 multiplexing — one connection handles all requests
        self._h2 = None
        try:
            from .h2_transport import H2Transport, H2_AVAILABLE
            if H2_AVAILABLE:
                self._h2 = H2Transport(
                    self.connect_host, self.sni_host, self.verify_ssl,
                    sni_hosts=self._sni_hosts,
                )
                log.info("HTTP/2 multiplexing available — "
                         "all requests will share one connection")
        except ImportError:
            pass

        if len(self._sni_hosts) > 1:
            log.info("SNI rotation pool (%d): %s",
                     len(self._sni_hosts), ", ".join(self._sni_hosts))
        if self._parallel_relay > 1:
            log.info("Fan-out relay: %d parallel Apps Script instances per request",
                     self._parallel_relay)
        log.info(
            "Execution monitor enabled: reporting total every %.0fs",
            self._execution_report_interval,
        )
        log.info(
            "Batch config: micro=%.0fms macro=%.0fms max=%d",
            self._batch_window_micro * 1000.0,
            self._batch_window_macro * 1000.0,
            self._batch_max,
        )

        # Exit node — optional second-hop relay with a non-Google exit IP.
        # Useful for sites that block GCP/Apps Script IPs (e.g. ChatGPT).
        en_cfg = config.get("exit_node") or {}
        self._exit_node_enabled: bool = bool(en_cfg.get("enabled", False))
        self._exit_node_provider: str = self._normalize_exit_node_provider(
            en_cfg.get("provider"),
        )
        self._exit_node_url: str = self._resolve_exit_node_url(
            self._exit_node_provider,
            en_cfg,
        )
        self._exit_node_psk: str = str(en_cfg.get("psk") or "")
        self._exit_node_mode: str = str(en_cfg.get("mode") or "selective").lower()
        if self._exit_node_mode not in ("full", "selective"):
            self._exit_node_mode = "selective"
        self._exit_node_hosts: frozenset[str] = frozenset(
            str(h).lower().strip().lstrip(".")
            for h in (en_cfg.get("hosts") or [])
            if h
        )
        if self._exit_node_enabled and self._exit_node_url:
            log.info(
                "Exit node enabled [mode=%s, provider=%s]: %s",
                self._exit_node_mode,
                self._exit_node_provider,
                self._exit_node_url,
            )
        elif self._exit_node_enabled:
            log.warning(
                "Exit node is enabled but no URL is configured for provider '%s'",
                self._exit_node_provider,
            )

        # Capability log for content encodings.
        log.info("Response codecs: %s", codec.supported_encodings())

    # ── helpers ───────────────────────────────────────────────────

    @staticmethod
    def _cfg_int(config: dict, key: str, default: int, *, minimum: int = 1) -> int:
        try:
            value = int(config.get(key, default))
        except (TypeError, ValueError):
            value = default
        return max(minimum, value)

    @staticmethod
    def _cfg_float(config: dict, key: str, default: float,
                   *, minimum: float = 0.1) -> float:
        try:
            value = float(config.get(key, default))
        except (TypeError, ValueError):
            value = default
        return max(minimum, value)

    # ── State persistence ────────────────────────────────────────────
    # On-disk format version. Bump when the JSON schema changes
    # incompatibly so older daemons don't try to consume newer state files.
    _STATE_SCHEMA_VERSION = 1

    def _load_state(self) -> None:
        """Restore exec counters + blacklist from disk, if a fresh file exists.

        Stale data — i.e. data whose `window_started_at` doesn't match the
        current UTC quota window — is silently discarded. Otherwise a daemon
        restarted Tuesday morning would reapply Monday's exhausted blacklist
        and refuse to use scripts that have already reset on Google's clock.

        Corrupt / unreadable state is also ignored (logged at WARNING). We
        prefer "lost the persisted counters" to "refused to start" because
        the worst case is one day's worth of imperfect quota awareness, not
        the user being locked out of their own proxy.
        """
        try:
            with open(self._state_path) as f:
                data = json.load(f)
        except FileNotFoundError:
            return
        except (OSError, json.JSONDecodeError) as exc:
            log.warning("Could not read relay state at %s (%s) — starting fresh",
                        self._state_path, exc)
            return

        if not isinstance(data, dict):
            log.warning("Relay state at %s is malformed — starting fresh",
                        self._state_path)
            return

        version = data.get("version")
        if version != self._STATE_SCHEMA_VERSION:
            log.info(
                "Relay state at %s has version=%r, expected %d — discarding "
                "(harmless: counters reset for the current window only)",
                self._state_path, version, self._STATE_SCHEMA_VERSION,
            )
            return

        saved_window = int(data.get("window_started_at", 0))
        current_window = self._utc_quota_window_start()
        if saved_window != current_window:
            log.info(
                "Relay state is from a previous UTC quota window "
                "(saved=%d, current=%d) — discarding stale counters",
                saved_window, current_window,
            )
            return

        self._exec_total = int(data.get("exec_total", 0))
        self._exec_per_sid = {
            str(k): int(v)
            for k, v in (data.get("exec_per_sid") or {}).items()
            if isinstance(v, (int, float))
        }
        self._exec_warned = set(data.get("exec_warned") or [])
        # Restore blacklist — drop entries whose `until` timestamp is already
        # in the past, so we don't carry expired bans forward unnecessarily.
        now = time.time()
        for sid, until in (data.get("sid_blacklist") or {}).items():
            try:
                until_ts = float(until)
            except (TypeError, ValueError):
                continue
            if until_ts > now:
                self._sid_blacklist[str(sid)] = until_ts
        for sid, reason in (data.get("sid_blacklist_reasons") or {}).items():
            if str(sid) in self._sid_blacklist:
                self._sid_blacklist_reasons[str(sid)] = str(reason)

        log.info(
            "Restored relay state: %d total exec, %d SIDs tracked, %d blacklisted",
            self._exec_total, len(self._exec_per_sid), len(self._sid_blacklist),
        )

    def _serialize_state(self) -> dict:
        """Build the JSON-friendly snapshot written to disk."""
        return {
            "version": self._STATE_SCHEMA_VERSION,
            "window_started_at": self._exec_window_started_at,
            "exec_total": self._exec_total,
            "exec_per_sid": dict(self._exec_per_sid),
            "exec_warned": sorted(self._exec_warned),
            "sid_blacklist": {k: v for k, v in self._sid_blacklist.items()},
            "sid_blacklist_reasons": dict(self._sid_blacklist_reasons),
            "saved_at": int(time.time()),
        }

    def _save_state_sync(self) -> None:
        """Atomic write: serialize → tmp file → rename. Same dir as target so
        the rename stays on the same filesystem (rename is atomic only when
        both sides live on the same device)."""
        try:
            payload = json.dumps(self._serialize_state(), indent=2).encode()
        except Exception as exc:
            log.warning("Could not serialize relay state: %s", exc)
            return
        target_dir = os.path.dirname(os.path.abspath(self._state_path)) or "."
        try:
            os.makedirs(target_dir, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(
                prefix=".relay_state.", suffix=".json.tmp", dir=target_dir,
            )
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(payload)
                os.replace(tmp_path, self._state_path)
                if os.name == "posix":
                    try:
                        os.chmod(self._state_path, 0o600)
                    except OSError:
                        pass
            except Exception:
                # Best-effort cleanup of the tmp file if rename failed.
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
        except OSError as exc:
            log.warning("Could not persist relay state to %s (%s)",
                        self._state_path, exc)

    async def _save_state(self) -> None:
        """Async-safe wrapper. Flushes state to disk under _state_lock so the
        periodic flush + shutdown flush can never race each other."""
        async with self._state_lock:
            # Run the blocking write off the event loop. The state is small
            # (<10 KB) so the I/O is microsecond-scale, but we still avoid
            # blocking other tasks if the disk is on a slow medium.
            await asyncio.get_running_loop().run_in_executor(
                None, self._save_state_sync,
            )
            self._state_dirty = False

    async def _state_persist_loop(self) -> None:
        """Background task: periodically flush state when something changed.

        Skips the write when nothing has changed since the last flush so an
        idle proxy doesn't burn disk writes every 30s. The dirty flag is set
        from `_record_execution` and `_blacklist_sid` (the only mutators that
        meaningfully change persisted state).
        """
        while True:
            try:
                await asyncio.sleep(self._state_persist_interval)
                if self._state_dirty:
                    await self._save_state()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                log.debug("State persist loop error: %s", exc)

    @staticmethod
    def _utc_quota_window_start() -> int:
        """Return the epoch second of the current UTC daily quota window.

        Apps Script quotas reset on Google's clock (Pacific Time = UTC-7/-8).
        We approximate with a fixed UTC-7 offset for code simplicity; the
        worst-case drift during DST is one hour of "wait longer than needed",
        which is safe — we just don't retry an exhausted SID quite as fast
        as theoretically possible. Everything internally is normalized to UTC.
        """
        now = datetime.datetime.now(datetime.timezone.utc)
        # Effective reset moment = midnight Pacific = 07:00 UTC (approx).
        reset_hour_utc = 7
        candidate = now.replace(hour=reset_hour_utc, minute=0,
                                second=0, microsecond=0)
        if now < candidate:
            candidate -= datetime.timedelta(days=1)
        return int(candidate.timestamp())

    @classmethod
    def _utc_quota_next_reset(cls) -> int:
        """Epoch second of the *next* UTC-aligned quota reset moment."""
        return cls._utc_quota_window_start() + 86400

    def _maybe_roll_quota_window(self) -> None:
        """Reset per-SID counters when we cross a UTC reset boundary."""
        current_window = self._utc_quota_window_start()
        if current_window != self._exec_window_started_at:
            log.info(
                "Apps Script daily quota window rolled over (UTC reset). "
                "Per-SID counters reset; %d total executions logged in "
                "previous window.", self._exec_total,
            )
            self._exec_window_started_at = current_window
            self._exec_per_sid.clear()
            self._exec_warned.clear()
            # Drop quota-reason blacklist entries — the window has reset.
            for sid in list(self._sid_blacklist.keys()):
                if self._sid_blacklist_reasons.get(sid) == "quota":
                    self._sid_blacklist.pop(sid, None)
                    self._sid_blacklist_reasons.pop(sid, None)

    def _record_execution(self, sid: str, count: int = 1) -> None:
        """Record consumed Apps Script executions per-SID and globally.

        The per-SID counter drives the load-aware picker in _next_script_id —
        scripts approaching the 20k daily cap get soft-deprioritized, and the
        80% threshold is logged once so users can rotate before hard exhaustion.
        """
        if not sid or count <= 0:
            return
        self._maybe_roll_quota_window()
        self._exec_total += count
        self._exec_per_sid[sid] = self._exec_per_sid.get(sid, 0) + count
        self._state_dirty = True
        if (self._exec_per_sid[sid] >= self._daily_quota_warn_at
                and sid not in self._exec_warned):
            self._exec_warned.add(sid)
            log.warning(
                "Script %s at %d/%d daily executions (≥80%% of cap). "
                "Add another deployment to script_ids before exhaustion.",
                sid[-8:] if len(sid) > 8 else sid,
                self._exec_per_sid[sid], self._daily_quota_limit,
            )

    async def _execution_logger(self):
        """Log execution usage every N seconds, only when the count changed."""
        interval = self._execution_report_interval
        last_reported = -1
        while True:
            try:
                await asyncio.sleep(interval)
                self._maybe_roll_quota_window()
                if self._exec_total != last_reported:
                    last_reported = self._exec_total
                    log.info("Apps Script executions used so far: %d", self._exec_total)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                log.debug("Execution logger error: %s", exc)

    def _ssl_ctx(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        if certifi is not None:
            try:
                ctx.load_verify_locations(cafile=certifi.where())
            except Exception:
                pass
        if not self.verify_ssl:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _h2_available(self) -> bool:
        return (
            self._h2 is not None
            and self._h2.is_connected
            and time.time() >= self._h2_disabled_until
        )

    def _record_h2_success(self) -> None:
        self._h2_failure_streak = 0

    def _record_h2_failure(self, exc: Exception) -> None:
        self._h2_failure_streak += 1
        # Extend the cooldown window on every failure so a burst of concurrent
        # failures doesn't shorten the effective cooldown.
        self._h2_disabled_until = max(
            self._h2_disabled_until,
            time.time() + self._H2_FAILURE_COOLDOWN,
        )
        # Log exactly once when the threshold is first crossed.  Using ==
        # (not >=) avoids re-logging on every subsequent failure from
        # concurrent in-flight requests that all fail at the same moment.
        if self._h2_failure_streak == self._H2_FAILURE_THRESHOLD:
            log.warning(
                "H2 temporarily disabled for %.0fs after %d consecutive failures (%s)",
                self._H2_FAILURE_COOLDOWN,
                self._h2_failure_streak,
                type(exc).__name__,
            )

    def _stream_download_allowed(self, url: str) -> bool:
        host = self._host_key(url)
        if not host:
            return True
        until = self._stream_download_disabled_until.get(host, 0.0)
        if until > time.time():
            return False
        if until:
            self._stream_download_disabled_until.pop(host, None)
        return True

    def _mark_stream_download_failure(self, url: str, reason: str) -> None:
        host = self._host_key(url)
        if not host:
            return
        self._stream_download_disabled_until[host] = (
            time.time() + self._DOWNLOAD_STREAM_COOLDOWN
        )
        log.warning(
            "Parallel streaming disabled for host %s for %.0fs after failure (%s)",
            host, self._DOWNLOAD_STREAM_COOLDOWN, reason,
        )

    def stream_download_allowed(self, url: str) -> bool:
        return self._stream_download_allowed(url)

    async def _open(self):
        """Open a TLS connection to the CDN.

        - TCP_NODELAY is set on the underlying socket so small H2/H1 writes
          aren't held back by Nagle's algorithm (up to ~40 ms per batch).
        - The *server_hostname* parameter sets the **TLS SNI** extension;
          we rotate across `self._sni_hosts` so DPI can't fingerprint
          "always www.google.com" from the client side.
        """
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setblocking(False)
        try:
            await loop.sock_connect(sock, (self.connect_host, 443))
            return await asyncio.open_connection(
                sock=sock,
                ssl=self._ssl_ctx(),
                server_hostname=self._next_sni(),
            )
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            raise

    def _next_sni(self) -> str:
        """Round-robin the next SNI from the rotation pool."""
        sni = self._sni_hosts[self._sni_idx % len(self._sni_hosts)]
        self._sni_idx += 1
        return sni

    async def _ensure_sni_ranked(self) -> None:
        if len(self._sni_hosts) <= 1:
            return
        task = self._sni_probe_task
        if task is None:
            task = self._spawn(self._rank_sni_hosts())
            self._sni_probe_task = task
        try:
            await task
        except Exception as exc:
            log.debug("SNI probe failed: %s", exc)

    async def _rank_sni_hosts(self) -> None:
        sid = self._script_ids[0]
        original = list(self._sni_hosts)

        ranked: list[tuple[float, str]] = []
        failed: list[str] = []
        for sni in original:
            result = await self._probe_sni_latency(sni, sid)
            if result is None:
                failed.append(sni)
            else:
                ranked.append((result, sni))

        if not ranked:
            return

        ranked.sort(key=lambda item: item[0])
        reordered = [sni for _, sni in ranked] + failed
        if reordered == original:
            log.info(
                "SNI probe kept order: %s",
                ", ".join(f"{sni} ({ms:.0f}ms)" for ms, sni in ranked),
            )
            return

        self._sni_hosts = reordered
        self._sni_idx = 0
        if self._h2 is not None:
            self._h2._sni_hosts = list(reordered)
            self._h2._sni_idx = 0
        log.info(
            "SNI pool re-ranked by local probe: %s",
            ", ".join(f"{sni} ({ms:.0f}ms)" for ms, sni in ranked),
        )
        if failed:
            log.info("SNI probe timed out: %s", ", ".join(failed))

    async def _probe_sni_latency(self, sni: str, sid: str) -> float | None:
        samples: list[float] = []
        for _ in range(2):
            sample = await self._probe_sni_latency_once(sni, sid)
            if sample is not None:
                samples.append(sample)
        if not samples:
            return None
        return statistics.median(samples)

    async def _probe_sni_latency_once(self, sni: str, sid: str) -> float | None:
        payload = json.dumps(
            {"m": "GET", "u": "http://example.com/", "k": self.auth_key}
        ).encode()
        request = (
            f"POST /macros/s/{sid}/exec HTTP/1.1\r\n"
            f"Host: {self.http_host}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode() + payload
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setblocking(False)
        started = time.perf_counter()
        reader = None
        writer = None
        try:
            await asyncio.wait_for(
                loop.sock_connect(sock, (self.connect_host, 443)),
                timeout=self._sni_probe_timeout,
            )
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    sock=sock,
                    ssl=self._ssl_ctx(),
                    server_hostname=sni,
                ),
                timeout=self._sni_probe_timeout,
            )
            writer.write(request)
            await asyncio.wait_for(writer.drain(), timeout=self._sni_probe_timeout)

            head = b""
            while b"\r\n\r\n" not in head and len(head) < 8192:
                chunk = await asyncio.wait_for(
                    reader.read(512), timeout=self._sni_probe_timeout,
                )
                if not chunk:
                    break
                head += chunk
            if not head.startswith(b"HTTP/"):
                return None
            return (time.perf_counter() - started) * 1000
        except Exception:
            return None
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            elif sock.fileno() != -1:
                try:
                    sock.close()
                except Exception:
                    pass

    async def _acquire(self):
        """Get a healthy TLS connection from pool (TTL-checked) or open new."""
        now = asyncio.get_running_loop().time()
        async with self._pool_lock:
            while self._pool:
                reader, writer, created = self._pool.pop()
                if (now - created) < self._conn_ttl and not reader.at_eof():
                    # Eagerly replace the connection we just took
                    self._spawn(self._add_conn_to_pool())
                    return reader, writer, created
                try:
                    writer.close()
                except Exception:
                    pass
        reader, writer = await asyncio.wait_for(
            self._open(), timeout=self._tls_connect_timeout
        )
        # Pool was empty — trigger aggressive background refill
        if not self._refilling:
            self._refilling = True
            self._spawn(self._refill_pool())
        return reader, writer, asyncio.get_running_loop().time()

    async def _release(self, reader, writer, created):
        """Return a connection to the pool if still young and healthy."""
        now = asyncio.get_running_loop().time()
        if (now - created) >= self._conn_ttl or reader.at_eof():
            try:
                writer.close()
            except Exception:
                pass
            return
        async with self._pool_lock:
            if len(self._pool) < self._pool_max:
                self._pool.append((reader, writer, created))
            else:
                try:
                    writer.close()
                except Exception:
                    pass

    def _next_script_id(self) -> str:
        """Pick the least-loaded, non-blacklisted script ID.

        Load awareness: among non-blacklisted IDs, prefer the one with the
        lowest current daily execution count. Ties are broken by round-robin
        (`_script_idx`) so warm/keepalive distribution still spreads.

        If all IDs are blacklisted, expired entries are pruned and we fall
        back to plain round-robin so traffic still flows. A fully
        quota-blacklisted pool means *every* deployment is exhausted — the
        caller will see relay errors, which is the correct visible signal.
        """
        n = len(self._script_ids)
        if n == 1:
            return self._script_ids[0]

        eligible = [s for s in self._script_ids if not self._is_sid_blacklisted(s)]
        if not eligible:
            # Everything is blacklisted — drop expired transient entries and
            # try again. Quota entries (24h) intentionally survive prune.
            self._prune_blacklist(force=False)
            eligible = [s for s in self._script_ids if not self._is_sid_blacklisted(s)]
        if not eligible:
            # All quota-exhausted — last-resort plain round-robin so the
            # caller at least gets a real error response from one of them.
            sid = self._script_ids[self._script_idx % n]
            self._script_idx += 1
            return sid

        # Lowest execution count first; tie-break with rotating index so we
        # don't always pick the same SID under a tied empty pool.
        offset = self._script_idx % n
        self._script_idx += 1
        eligible.sort(
            key=lambda s: (
                self._exec_per_sid.get(s, 0),
                (self._script_ids.index(s) - offset) % n,
            )
        )
        return eligible[0]

    def _is_sid_blacklisted(self, sid: str) -> bool:
        until = self._sid_blacklist.get(sid, 0.0)
        if until and until > time.time():
            return True
        if until:
            self._sid_blacklist.pop(sid, None)
            self._sid_blacklist_reasons.pop(sid, None)
        return False

    def _blacklist_sid(self, sid: str, reason: str = "") -> None:
        """Blacklist a script ID with a reason-aware TTL.

        Quota exhaustion (reason="quota") holds until the next UTC-aligned
        reset window — anywhere from a few minutes to ~24 hours away — since
        the underlying limit recovers on Google's clock, not ours. Other
        failures use the short generic TTL so transient blips don't burn IDs.
        """
        if len(self._script_ids) <= 1:
            return  # Nothing to fall back to — blacklist would be pointless.
        if reason == "quota":
            ttl_until = self._utc_quota_next_reset()
            self._sid_blacklist[sid] = ttl_until
            self._sid_blacklist_reasons[sid] = "quota"
            remaining = max(0, int(ttl_until - time.time()))
            log.warning(
                "Blacklisted script %s until UTC quota reset "
                "(~%dh%02dm) — daily Apps Script cap exhausted",
                sid[-8:] if len(sid) > 8 else sid,
                remaining // 3600, (remaining % 3600) // 60,
            )
        else:
            self._sid_blacklist[sid] = time.time() + self._blacklist_ttl
            self._sid_blacklist_reasons[sid] = reason or "transient"
            log.warning("Blacklisted script %s for %ds%s",
                        sid[-8:] if len(sid) > 8 else sid,
                        int(self._blacklist_ttl),
                        f" ({reason})" if reason else "")
        # Quota bans must survive a restart — mark dirty so the persist
        # loop flushes promptly. Transient bans usually expire before the
        # next 30s flush so persisting them is a nice-to-have but not
        # load-bearing for correctness.
        self._state_dirty = True

    def _prune_blacklist(self, force: bool = False) -> None:
        now = time.time()
        for sid, until in list(self._sid_blacklist.items()):
            if until <= now:
                self._sid_blacklist.pop(sid, None)
                self._sid_blacklist_reasons.pop(sid, None)
            elif force and self._sid_blacklist_reasons.get(sid) != "quota":
                # Force-prune drops only transient bans — quota stays put.
                self._sid_blacklist.pop(sid, None)
                self._sid_blacklist_reasons.pop(sid, None)

    def _pick_fanout_sids(self, key: str | None) -> list[str]:
        """Pick up to `parallel_relay` distinct non-blacklisted script IDs.

        The first ID is the stable per-host choice (same as single-shot
        routing); the rest are filled from the remaining pool. This keeps
        session-sensitive hosts pinned to one script while still racing
        extras for lower tail latency.
        """
        if self._parallel_relay <= 1 or len(self._script_ids) <= 1:
            return [self._script_id_for_key(key)]
        primary = self._script_id_for_key(key)
        picked = [primary]
        others = [s for s in self._script_ids
                  if s != primary and not self._is_sid_blacklisted(s)]
        # Round-robin-ish selection from `others`
        for sid in others:
            if len(picked) >= self._parallel_relay:
                break
            picked.append(sid)
        return picked

    @staticmethod
    def _host_key(url_or_host: str | None) -> str:
        """Return a stable routing key for a URL or host string."""
        if not url_or_host:
            return ""
        parsed = urlparse(url_or_host if "://" in url_or_host else f"https://{url_or_host}")
        host = parsed.hostname or url_or_host
        return host.lower().rstrip(".")

    @classmethod
    def _coalesce_key(cls, url: str, headers: dict | None) -> str:
        """Build a stable coalesce key for an in-flight request.

        Two requests with the same key share one upstream fetch. We include
        the headers that legitimately change response content (Accept,
        Accept-Language, sec-fetch-*) and a UA *bucket* (not the raw UA).
        Bucketing means devices A and B on a LAN can dedupe each other's
        identical asset requests; using the raw UA would prevent that.
        """
        key = [url]
        if headers:
            lowered = {str(k).lower(): str(v) for k, v in headers.items()}
            for name in cls._COALESCE_VARY_HEADERS:
                value = lowered.get(name)
                if value:
                    key.append(f"{name}={value}")
            ua_bucket = cls._ua_bucket(lowered.get("user-agent"))
            key.append(f"ua-bucket={ua_bucket}")
        return "\n".join(key)

    @classmethod
    def _retry_attempts_for_payload(cls, payload: dict) -> int:
        method = str(payload.get("m", "GET")).upper()
        return 2 if method in cls._SAFE_RETRY_METHODS else 1

    @staticmethod
    def _render_streaming_headers(resp_headers: dict, total_size: int) -> bytes:
        lines = ["HTTP/1.1 200 OK"]
        skip = {
            "transfer-encoding",
            "connection",
            "keep-alive",
            "content-length",
            "content-range",
        }
        for key, value in resp_headers.items():
            if key.lower() in skip:
                continue
            lines.append(f"{key}: {value}")
        lines.append(f"Content-Length: {total_size}")
        lines.append("")
        lines.append("")
        return "\r\n".join(lines).encode()

    async def _relay_payload_h1(self, payload: dict) -> bytes:
        attempts = self._retry_attempts_for_payload(payload)
        async with self._semaphore:
            for attempt in range(attempts):
                try:
                    return await asyncio.wait_for(
                        self._relay_single(payload), timeout=self._relay_timeout,
                    )
                except Exception as exc:
                    if attempt < attempts - 1:
                        log.debug(
                            "H1 relay attempt %d failed (%s: %s), retrying",
                            attempt + 1, type(exc).__name__, exc,
                        )
                        await self._flush_pool()
                    else:
                        raise

    async def _range_probe(self, url: str, headers: dict, start_off: int,
                           end_off: int, *, max_tries: int = 3) -> bytes:
        probe_headers = dict(headers) if headers else {}
        probe_headers["Range"] = f"bytes={start_off}-{end_off}"
        probe_payload = self._build_payload("GET", url, probe_headers, b"")
        last_raw = b""
        last_status = 0
        for attempt in range(max_tries):
            try:
                last_raw = await self._relay_payload_h1(probe_payload)
            except Exception as exc:
                if attempt == max_tries - 1:
                    raise
                log.warning(
                    "Initial range probe %d-%d retry %d/%d failed: %r",
                    start_off, end_off, attempt + 1, max_tries, exc,
                )
                await asyncio.sleep(0.3 * (attempt + 1))
                continue

            last_status, _, _ = split_raw_response(last_raw)
            if last_status == 206 or last_status < 500:
                return last_raw
            if attempt < max_tries - 1:
                log.warning(
                    "Initial range probe %d-%d retry %d/%d: status %d",
                    start_off, end_off, attempt + 1, max_tries, last_status,
                )
                await asyncio.sleep(0.3 * (attempt + 1))
        return last_raw

    # ── Per-host stats ────────────────────────────────────────────

    def _record_site(self, url: str, bytes_: int, latency_ns: int,
                     errored: bool) -> None:
        host = self._host_key(url)
        if not host:
            return
        stat = self._per_site.get(host)
        if stat is None:
            stat = HostStat()
            self._per_site[host] = stat
        stat.requests += 1
        stat.bytes += max(0, int(bytes_))
        stat.total_latency_ns += max(0, int(latency_ns))
        if errored:
            stat.errors += 1

    def stats_snapshot(self) -> dict:
        """Return a point-in-time snapshot of traffic + script health."""
        per_site = []
        for host, s in self._per_site.items():
            avg_ms = (s.total_latency_ns / s.requests / 1e6) if s.requests else 0.0
            per_site.append({
                "host": host,
                "requests": s.requests,
                "errors": s.errors,
                "bytes": s.bytes,
                "avg_ms": round(avg_ms, 1),
            })
        per_site.sort(key=lambda x: x["bytes"], reverse=True)
        now = time.time()
        blacklisted = [
            {"sid": sid[-12:] if len(sid) > 12 else sid,
             "expires_in_s": int(max(0, until - now))}
            for sid, until in self._sid_blacklist.items() if until > now
        ]
        return {
            "per_site": per_site,
            "blacklisted_scripts": blacklisted,
            "sni_rotation": list(self._sni_hosts),
            "parallel_relay": self._parallel_relay,
        }

    async def _stats_logger(self):
        """Periodically log top hosts by bytes. DEBUG-level, low overhead."""
        interval = STATS_LOG_INTERVAL
        top_n = STATS_LOG_TOP_N
        while True:
            try:
                await asyncio.sleep(interval)
                if not log.isEnabledFor(logging.DEBUG) or not self._per_site:
                    continue
                snap = self.stats_snapshot()
                top = snap["per_site"][:top_n]
                log.debug("── Per-host stats (top %d by bytes) ──", len(top))
                for row in top:
                    log.debug(
                        "  %-40s %5d req  %2d err  %8d KB  avg %7.1f ms",
                        row["host"][:40], row["requests"], row["errors"],
                        row["bytes"] // 1024, row["avg_ms"],
                    )
                if snap["blacklisted_scripts"]:
                    log.debug("  blacklisted scripts: %s",
                              ", ".join(f"{b['sid']} ({b['expires_in_s']}s)"
                                        for b in snap["blacklisted_scripts"]))
            except asyncio.CancelledError:
                break
            except Exception as e:
                log.debug("Stats logger error: %s", e)

    def _script_id_for_key(self, key: str | None = None) -> str:
        """Pick a stable Apps Script ID for a host or fallback to round-robin.

        When multiple deployments are configured, using a stable mapping per
        host reduces IP/session churn for sites that are sensitive to endpoint
        changes. If no key is available, we keep the older round-robin fallback
        so warmup/keepalive traffic still distributes normally.

        Blacklisted IDs are skipped by probing forward in the list until a
        healthy one is found; if none, the stable pick is returned anyway.
        """
        if len(self._script_ids) == 1:
            return self._script_ids[0]
        if not key:
            return self._next_script_id()
        digest = hashlib.sha1(key.encode("utf-8")).digest()
        base = int.from_bytes(digest[:4], "big") % len(self._script_ids)
        n = len(self._script_ids)
        for offset in range(n):
            sid = self._script_ids[(base + offset) % n]
            if not self._is_sid_blacklisted(sid):
                return sid
        return self._script_ids[base]

    def _exec_path(self, url_or_host: str | None = None) -> str:
        """Get the Apps Script endpoint path (/dev or /exec)."""
        sid = self._script_id_for_key(self._host_key(url_or_host))
        return self._exec_path_for_sid(sid)

    def _exec_path_for_sid(self, sid: str) -> str:
        """Build the /macros/s/<sid>/(dev|exec) path for a specific script ID."""
        return f"/macros/s/{sid}/{'dev' if self._dev_available else 'exec'}"
    async def _flush_pool(self):
        """Close all pooled connections (they may be stale after errors)."""
        async with self._pool_lock:
            for _, writer, _ in self._pool:
                try:
                    writer.close()
                except Exception:
                    pass
            self._pool.clear()

    async def _refill_pool(self):
        """Background: open connections in parallel to refill empty pool."""
        try:
            coros = [self._add_conn_to_pool() for _ in range(8)]
            await asyncio.gather(*coros, return_exceptions=True)
        finally:
            self._refilling = False

    async def _add_conn_to_pool(self):
        """Open one TLS connection and add it to the pool."""
        try:
            r, w = await asyncio.wait_for(self._open(), timeout=5)
            t = asyncio.get_running_loop().time()
            async with self._pool_lock:
                if len(self._pool) < self._pool_max:
                    self._pool.append((r, w, t))
                else:
                    try:
                        w.close()
                    except Exception:
                        pass
        except Exception:
            pass

    async def _pool_maintenance(self):
        """Continuously maintain healthy pool levels in background."""
        while True:
            try:
                await asyncio.sleep(3)
                now = asyncio.get_running_loop().time()

                # Purge expired / dead connections
                async with self._pool_lock:
                    alive = []
                    for r, w, t in self._pool:
                        if (now - t) < self._conn_ttl and not r.at_eof():
                            alive.append((r, w, t))
                        else:
                            try:
                                w.close()
                            except Exception:
                                pass
                    self._pool = alive
                    idle = len(self._pool)

                # Refill if below minimum idle threshold
                needed = max(0, self._pool_min_idle - idle)
                if needed > 0:
                    coros = [self._add_conn_to_pool()
                             for _ in range(min(needed, 5))]
                    await asyncio.gather(*coros, return_exceptions=True)

            except asyncio.CancelledError:
                break
            except Exception:
                pass

    async def _warm_pool(self):
        """Pre-open TLS connections in the background. Never blocks relay()."""
        if self._warmed:
            return
        self._warmed = True
        if self._sni_probe_task is None and len(self._sni_hosts) > 1:
            self._sni_probe_task = self._spawn(self._rank_sni_hosts())
        self._warm_task = self._spawn(self._do_warm())
        # Start continuous pool maintenance
        if self._maintenance_task is None:
            self._maintenance_task = self._spawn(self._pool_maintenance())
        # Periodic per-host stats logger (opt-in via log level)
        if self._stats_task is None:
            self._stats_task = self._spawn(self._stats_logger())
        if self._execution_task is None:
            self._execution_task = self._spawn(self._execution_logger())
        if self._decoy_task is None:
            self._decoy_task = self._spawn(self._decoy_loop())
        if self._state_persist_task is None:
            self._state_persist_task = self._spawn(self._state_persist_loop())
        # Start H2 connection (runs alongside H1 pool)
        if self._h2:
            self._spawn(self._h2_connect_and_warm())
        # H1 container keepalive — runs unconditionally so the Apps Script
        # container never goes cold even when H2 is unavailable.  When H2 IS
        # active its _keepalive_loop skips the ping; they do not double-fire.
        self._spawn(self._h1_container_keepalive())

    async def wait_until_warm(self, timeout: float | None = None) -> bool:
        """Start warmup and wait until the initial pool-open phase finishes.

        Returns True if warmup finished before timeout, else False.
        """
        await self._warm_pool()
        if self._pool_ready.is_set():
            return True
        try:
            if timeout is None or timeout <= 0:
                await self._pool_ready.wait()
            else:
                await asyncio.wait_for(self._pool_ready.wait(), timeout=timeout)
            return True
        except asyncio.TimeoutError:
            return False

    def _spawn(self, coro) -> asyncio.Task:
        """Create a task and keep a strong reference for clean cancellation."""
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return task

    async def close(self):
        """Cancel background tasks and close all pooled / H2 connections."""
        # Final state flush BEFORE cancelling bg tasks — the persist loop is
        # in `_bg_tasks` and we don't want it cancelled mid-write. Doing the
        # flush here also captures any exec increments from in-flight relays
        # that finished after the last periodic flush.
        if self._state_dirty:
            try:
                await self._save_state()
            except Exception as exc:
                log.debug("Final state flush: %s", exc)

        tasks = list(self._bg_tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._bg_tasks.clear()

        self._warm_task = None
        self._maintenance_task = None
        self._stats_task = None
        self._execution_task = None
        self._keepalive_task = None
        self._decoy_task = None
        self._state_persist_task = None

        await self._flush_pool()

        if self._h2:
            try:
                await self._h2.close()
            except Exception as exc:
                log.debug("h2 close: %s", exc)

    async def _h2_connect(self):
        """Connect the HTTP/2 transport in background."""
        if self._h2 is None:
            return
        if time.time() < self._h2_disabled_until:
            return
        try:
            await self._ensure_sni_ranked()
            await self._h2.ensure_connected()
            self._record_h2_success()
            log.info("H2 multiplexing active — one conn handles all requests")
        except Exception as e:
            self._record_h2_failure(e)
            log.warning(
                "H2 connect failed (%s: %s), using H1 pool fallback",
                type(e).__name__,
                e or "(no details)",
            )

    async def _h2_connect_and_warm(self):
        """Connect H2, pre-warm the Apps Script container, start keepalive."""
        await self._h2_connect()
        if self._h2_available():
            self._spawn(self._prewarm_script())
        # Always start keepalive — even on startup failure it will retry H2
        # once the cooldown expires instead of leaving H1-only permanently.
        if self._keepalive_task is None or self._keepalive_task.done():
            self._keepalive_task = self._spawn(self._keepalive_loop())

    async def _prewarm_script(self):
        """Pre-warm Apps Script and detect /dev fast path (no redirect)."""
        payload = json.dumps(
            {"m": "GET", "u": "http://example.com/", "k": self.auth_key}
        ).encode()
        hdrs = {"content-type": "application/json"}
        sid = self._script_ids[0]

        # Test /dev endpoint — returns data inline (no 302 redirect).
        # If it works, saves ~400ms per request by eliminating one round trip.
        try:
            dev_path = f"/macros/s/{sid}/dev"
            t0 = time.perf_counter()
            self._record_execution(sid)
            status, _, body = await asyncio.wait_for(
                self._h2.request(
                    method="POST", path=dev_path, host=self.http_host,
                    headers=hdrs, body=payload,
                ),
                timeout=15,
            )
            dt = (time.perf_counter() - t0) * 1000
            data = load_relay_json(body.decode(errors="replace"))
            if "s" in data:
                self._dev_available = True
                log.info("/dev fast path active (%.0fms, no redirect)", dt)
                return
        except Exception as e:
            log.debug("/dev test failed: %s", e)

        # Fallback: warm up with /exec
        try:
            exec_path = f"/macros/s/{sid}/exec"
            t0 = time.perf_counter()
            self._record_execution(sid)
            await asyncio.wait_for(
                self._h2.request(
                    method="POST", path=exec_path, host=self.http_host,
                    headers=hdrs, body=payload,
                ),
                timeout=15,
            )
            dt = (time.perf_counter() - t0) * 1000
            log.info("Apps Script pre-warmed in %.0fms", dt)
        except Exception as e:
            log.debug("Pre-warm failed: %s", e)

    async def _keepalive_loop(self):
        """Send periodic pings to keep Apps Script warm + H2 connection alive."""
        while True:
            try:
                # Keep a conservative cadence to avoid any chance of this loop
                # contending with foreground relay work.
                await asyncio.sleep(240)

                # If H2 is absent or still in cooldown, skip this tick.
                if self._h2 is None or time.time() < self._h2_disabled_until:
                    continue

                # Reconnect in background when needed, but bound it with a
                # timeout so recovery attempts can never stall the loop.
                if not self._h2.is_connected:
                    try:
                        await asyncio.wait_for(
                            self._h2.reconnect(),
                            timeout=max(self._tls_connect_timeout, 8.0),
                        )
                        self._record_h2_success()
                        log.info("H2 re-established after failure")
                    except Exception as exc:
                        self._record_h2_failure(exc)
                        continue

                # H2 PING to keep connection alive
                await self._h2.ping()

                # Apps Script keepalive — warm the container
                payload = {"m": "GET", "u": "http://example.com/", "k": self.auth_key}
                sid = self._script_id_for_key(self._host_key("example.com"))
                path = self._exec_path_for_sid(sid)
                t0 = time.perf_counter()
                self._record_execution(sid)
                await asyncio.wait_for(
                    self._h2.request(
                        method="POST", path=path, host=self.http_host,
                        headers={"content-type": "application/json"},
                        body=json.dumps(payload).encode(),
                    ),
                    timeout=20,
                )
                dt = (time.perf_counter() - t0) * 1000
                log.debug("Keepalive ping: %.0fms", dt)
            except asyncio.CancelledError:
                break
            except Exception as e:
                log.debug("Keepalive failed: %s", e)

    async def _decoy_loop(self):
        """Send anti-fingerprinting decoy traffic to www.google.com when idle.

        A long-lived TLS conn to a Google IP that *only* sees Apps Script
        POST traffic is itself a behavioral fingerprint — real browsers
        intersperse Google requests (autocomplete, doodle pings, suggestion
        polling, etc.). This loop emulates that pattern at random intervals
        when the user has been idle for at least 30s.

        Decoys are GETs on `www.google.com/` over the *same* H2 connection
        used for relay traffic — the request never touches Apps Script
        (different :authority), so it costs nothing against the daily quota.
        Crucially, decoys are skipped when H2 isn't connected — H1 fallback
        traffic isn't multiplexed and we'd contend with real requests.
        """
        idle_threshold = 30.0
        while True:
            try:
                # Random sleep 60-180s — irregular cadence is harder to
                # filter than a fixed interval.
                await asyncio.sleep(60 + random.random() * 120)

                if self._h2 is None or not self._h2.is_connected:
                    continue
                idle_for = time.time() - self._last_real_request_at
                if idle_for < idle_threshold:
                    continue

                # Plain GET on www.google.com — not Apps Script, no quota cost.
                # Cap the timeout tight so a hung decoy never starves real work.
                await asyncio.wait_for(
                    self._h2.request(
                        method="GET",
                        path="/",
                        host="www.google.com",
                        headers={
                            "user-agent": (
                                "Mozilla/5.0 (X11; Linux x86_64) "
                                "AppleWebKit/537.36 (KHTML, like Gecko) "
                                "Chrome/130.0.0.0 Safari/537.36"
                            ),
                            "accept": "text/html,application/xhtml+xml",
                        },
                    ),
                    timeout=8,
                )
                log.debug("Decoy traffic sent (idle %.0fs)", idle_for)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                # Decoys are best-effort — never escalate failures.
                log.debug("Decoy request failed (%s): %s",
                          type(exc).__name__, exc)

    async def _h1_container_keepalive(self):
        """Keep the Apps Script container warm via H1 when H2 keepalive is absent.

        H2's _keepalive_loop handles pings when H2 is connected.  When H2 is
        unavailable (library not installed, connection dropped) this coroutine
        takes over so the container never goes cold and causes slow cold-starts
        on the first video / streaming request after an idle period.
        """
        while True:
            try:
                await asyncio.sleep(240)   # same cadence as H2 keepalive
                if self._h2_available():
                    continue  # H2 keepalive is already pinging, skip
                payload = self._build_payload(
                    "GET", "http://example.com/", {}, b""
                )
                t0 = time.perf_counter()
                # _relay_payload_h1 has its own per-attempt timeout internally;
                # no outer wait_for needed (and adding one with a shorter
                # timeout would cancel valid in-progress relays early).
                await self._relay_payload_h1(payload)
                dt = (time.perf_counter() - t0) * 1000
                log.debug("H1 container keepalive: %.0fms", dt)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                log.debug("H1 container keepalive failed: %s", exc)

    async def _do_warm(self):
        """Open WARM_POOL_COUNT connections in parallel — failures are fine."""
        await self._ensure_sni_ranked()
        count = WARM_POOL_COUNT
        coros = [self._add_conn_to_pool() for _ in range(count)]
        results = await asyncio.gather(*coros, return_exceptions=True)
        opened = sum(1 for r in results if not isinstance(r, Exception))
        log.info("Pre-warmed %d/%d TLS connections", opened, count)
        # Signal that at least the pool-open phase finished so relay() can
        # stop waiting on the first request.
        self._pool_ready.set()

    def _auth_header(self) -> str:
        return f"X-Auth-Key: {self.auth_key}\r\n" if self.auth_key else ""

    # ── Exit node relay ───────────────────────────────────────────

    @staticmethod
    def _normalize_exit_node_provider(raw: object) -> str:
        provider = str(raw or "custom").strip().lower()
        aliases = {
            "val": "valtown",
            "val-town": "valtown",
            "cloudflare_worker": "cloudflare",
            "worker": "cloudflare",
            "cf": "cloudflare",
            "deno_deploy": "deno",
            "self_hosted": "vps",
            "self-hosted": "vps",
            "selfhosted": "vps",
            "server": "vps",
        }
        return aliases.get(provider, provider or "custom")

    @classmethod
    def _resolve_exit_node_url(cls, provider: str,
                               en_cfg: dict[str, object]) -> str:
        providers = en_cfg.get("providers")
        if not isinstance(providers, dict):
            providers = {}

        def _pick_from(mapping: dict[str, object], *keys: str) -> str:
            for key in keys:
                value = mapping.get(key)
                if isinstance(value, str):
                    value = value.strip()
                    if value:
                        return value.rstrip("/")
            return ""

        # Beginner-first: one URL field is enough for all providers.
        direct = _pick_from(en_cfg, "url")
        if direct:
            return direct

        if provider == "valtown":
            selected = _pick_from(en_cfg, "valtown_url", "val_url") or _pick_from(
                providers, "valtown", "val_town", "val",
            )
        elif provider == "cloudflare":
            selected = _pick_from(
                en_cfg, "cloudflare_url", "worker_url", "cf_url",
            ) or _pick_from(
                providers, "cloudflare", "cloudflare_worker", "worker", "cf",
            )
        elif provider == "deno":
            selected = _pick_from(en_cfg, "deno_url") or _pick_from(
                providers, "deno", "deno_deploy",
            )
        elif provider == "vps":
            selected = _pick_from(
                en_cfg, "vps_url", "server_url", "self_hosted_url",
            ) or _pick_from(
                providers, "vps", "self_hosted", "server",
            )
        else:
            selected = ""

        if selected:
            return selected
        # Backward compatibility for older config format.
        return _pick_from(en_cfg, "relay_url")

    def _exit_node_matches(self, url: str) -> bool:
        """Return True if this URL should be routed through the exit node."""
        if not self._exit_node_enabled or not self._exit_node_url:
            return False
        if self._exit_node_mode == "full":
            return True
        # selective: check if destination hostname matches configured list
        host = self._host_key(url)
        if not host:
            return False
        for pattern in self._exit_node_hosts:
            if host == pattern or host.endswith("." + pattern):
                return True
        return False

    async def _relay_via_exit_node(self, payload: dict) -> bytes:
        """Chain: Apps Script → edge relay (exit node) → Destination.

        Traffic path:
          Client → [domain fronting TLS] → Apps Script (Google)
                → [UrlFetchApp.fetch] → exit node (non-Google IP)
                → [fetch()] → Destination

        This preserves the DPI bypass (Apps Script is always the outbound
        connection from the client's perspective) while giving the destination
        a non-Google exit IP — fixing Cloudflare Turnstile, ChatGPT, etc.

        The inner payload going to the exit node is base64-encoded and sent as the
        body of the outer Apps Script relay call, so Apps Script POSTs it to
        the exit node URL on our behalf.
        """
        # Build inner payload: what the exit node will execute
        inner = dict(payload)
        inner["k"] = self._exit_node_psk
        inner_json = json.dumps(inner).encode()

        # Build outer payload: what Apps Script will fetch
        # Apps Script does:  UrlFetchApp.fetch(exit_node_url, { method: "POST", payload: inner_json })
        outer = self._build_payload(
            "POST",
            self._exit_node_url,
            {"Content-Type": "application/json"},
            inner_json,
        )
        # Override content-type explicitly so Apps Script sets it correctly
        outer["ct"] = "application/json"

        log.debug(
            "Exit node chain: Apps Script → %s → %s",
            self._exit_node_url.split("//", 1)[-1][:50],
            payload.get("u", "")[:60],
        )

        # Send through the batch collector so exit-node requests are coalesced
        # into fetchAll() alongside other concurrent requests, reducing Apps
        # Script quota usage.  _relay_with_retry bypasses batching entirely.
        raw = await self._batch_submit(outer)

        # raw is now the response from the exit node (inner relay JSON)
        # _parse_relay_response will decode it into the final HTTP response.
        # But we need to unwrap one level: Apps Script gives us exit node HTTP
        # response body (which is itself a relay JSON), so parse twice.
        _, _, apps_script_body = split_raw_response(raw)
        result = parse_relay_response(apps_script_body, self._max_response_body_bytes)
        log.debug("Exit node relay OK: %s", payload.get("u", "")[:80])
        return result

    # ── Apps Script relay (apps_script mode) ──────────────────────

    async def relay(self, method: str, url: str,
                    headers: dict, body: bytes = b"") -> bytes:
        """Relay an HTTP request through Apps Script.

        Features:
          - Pre-warms TLS connections on first call
          - Coalesces concurrent identical GET requests
          - Batches concurrent calls via fetchAll() (40ms window)
          - Retries once on connection failure
          - Concurrency-limited via semaphore

        Returns a raw HTTP response (status + headers + body).
        """
        # Mark "real activity" for the decoy loop's idle detector. Doing
        # this at the public entry point captures every user-driven request
        # exactly once, regardless of which internal path handles it.
        self._last_real_request_at = time.time()
        if not self._warmed:
            await self._warm_pool()

        # On the very first request, wait up to one TLS-connect-timeout for the
        # pool to have at least one open connection.  This prevents the first
        # browser request from racing onto a completely cold pool.  The wait is
        # capped so a slow network never blocks the user indefinitely — the
        # normal retry/fallback path handles it from there.
        if not self._pool_ready.is_set():
            try:
                await asyncio.wait_for(
                    asyncio.shield(self._pool_ready.wait()),
                    timeout=self._tls_connect_timeout,
                )
            except asyncio.TimeoutError:
                log.debug("Pool warm timeout — proceeding with cold pool")

        payload = self._build_payload(method, url, headers, body)

        # Exit node short-circuit: route to non-Google IP before Apps Script
        if self._exit_node_matches(url):
            t0 = time.perf_counter()
            errored = False
            try:
                return await asyncio.wait_for(
                    self._relay_via_exit_node(payload),
                    timeout=self._relay_timeout + self._tls_connect_timeout,
                )
            except Exception as exc:
                errored = True
                log.warning(
                    "Exit node failed for %s (%s: %s), falling back to Apps Script",
                    url[:60], type(exc).__name__, exc,
                )
            finally:
                latency_ns = int((time.perf_counter() - t0) * 1e9)
                self._record_site(url, 0, latency_ns, errored)
            # fall through to normal Apps Script relay on failure

        t0 = time.perf_counter()
        errored = False
        result: bytes = b""
        try:
            # Stateful/browser-navigation requests should preserve exact ordering
            # and header context; batching/coalescing is reserved for static fetches.
            if self._is_stateful_request(method, url, headers, body):
                result = await self._relay_with_retry(payload)
                return result

            # Coalesce concurrent GETs for the same URL.
            # CRITICAL: do NOT coalesce when a Range header is present —
            # parallel range downloads MUST each hit the server independently.
            has_range = False
            if headers:
                for k in headers:
                    if k.lower() == "range":
                        has_range = True
                        break
            if method == "GET" and not body and not has_range:
                result = await self._coalesced_submit(
                    self._coalesce_key(url, headers), payload,
                )
                return result

            result = await self._batch_submit(payload)
            return result
        except Exception:
            errored = True
            raise
        finally:
            latency_ns = int((time.perf_counter() - t0) * 1e9)
            self._record_site(url, len(result), latency_ns, errored)

    async def _coalesced_submit(self, key: str, payload: dict) -> bytes:
        """Dedup concurrent requests for the same URL (no Range header).

        Uses `_batch_lock` to atomically check-and-append, preventing a
        race where the owning task's `finally` pops the entry between
        the check and append by a second task.
        """
        loop = asyncio.get_running_loop()
        async with self._batch_lock:
            waiters = self._coalesce.get(key)
            if waiters is not None:
                future = loop.create_future()
                waiters.append(future)
                log.debug("Coalesced request: %s", key.split("\n", 1)[0][:60])
                waiting = True
            else:
                self._coalesce[key] = []
                waiting = False

        if waiting:
            return await future

        try:
            result = await self._batch_submit(payload)
        except Exception as e:
            async with self._batch_lock:
                waiters = self._coalesce.pop(key, [])
            for f in waiters:
                if not f.done():
                    f.set_exception(e)
            raise

        async with self._batch_lock:
            waiters = self._coalesce.pop(key, [])
        for f in waiters:
            if not f.done():
                f.set_result(result)
        return result

    async def relay_parallel(self, method: str, url: str,
                             headers: dict, body: bytes = b"",
                             chunk_size: int = 512 * 1024,
                             max_parallel: int = 8,
                             max_chunks: int = 256,
                             min_size: int = 0) -> bytes:
        """Relay with parallel range acceleration for large downloads.

        Strategy:
          1. Send initial GET with Range: bytes=0-<chunk_size-1>
          2. If target returns 206 (supports ranges), fetch remaining
             chunks concurrently via HTTP/2 multiplexing.
          3. If target returns 200 (no range support) or small file,
             return the single response.

        Since each Apps Script call takes ~2s regardless of payload size,
        we use:
          - 512 KB chunks (fewer relay calls, lower quota pressure)
          - Up to 8 chunks in flight at once via H2 multiplexing
          - Aggregate throughput of ~2 MB per round-trip (~2-3s)
        """
        if method != "GET" or body:
            return await self.relay(method, url, headers, body)

        # Probe: first chunk with Range header
        first_resp = await self._range_probe(url, headers, 0, chunk_size - 1)

        status, resp_hdrs, resp_body = split_raw_response(first_resp)

        # No range support → return the single response as-is (status 200
        # from the origin). The client sent a plain GET, so 200 is what it
        # expects.
        if status != 206:
            return first_resp

        # Parse total size from Content-Range: "bytes 0-262143/1048576"
        parsed_range = parse_content_range(resp_hdrs.get("content-range", ""))
        if not parsed_range:
            # Can't parse — downgrade to 200 so the client (which sent a
            # plain GET) doesn't get confused by 206 + Content-Range.
            return self._rewrite_206_to_200(first_resp)
        first_start, first_end, total_size = parsed_range
        first_err = validate_range_response(
            status, resp_hdrs, resp_body, first_start, first_end, total_size,
        )
        if first_start != 0 or first_err:
            return self._rewrite_206_to_200(first_resp)
        if total_size > self._max_response_body_bytes:
            return error_response(
                502,
                "Relay response exceeds cap "
                f"({self._max_response_body_bytes} bytes). "
                "Increase max_response_body_bytes if your system has enough RAM.",
            )
        if min_size > 0 and total_size < min_size:
            return self._rewrite_206_to_200(first_resp)
        if max_chunks > 0:
            required_chunk_size = max(
                chunk_size,
                (total_size + max_chunks - 1) // max_chunks,
            )
            if required_chunk_size != chunk_size:
                log.info(
                    "Parallel download tuning: chunk size raised from %d KB to %d KB "
                    "to keep request count under %d",
                    chunk_size // 1024,
                    required_chunk_size // 1024,
                    max_chunks,
                )
                chunk_size = required_chunk_size

        # Small file: probe already fetched it all. MUST rewrite to 200
        # because the client never sent a Range header — a stray 206 here
        # breaks fetch()/XHR on sites like x.com and Cloudflare challenges.
        if total_size <= chunk_size or len(resp_body) >= total_size:
            return self._rewrite_206_to_200(first_resp)

        # Calculate remaining ranges
        ranges = []
        start = len(resp_body)
        while start < total_size:
            end = min(start + chunk_size - 1, total_size - 1)
            ranges.append((start, end))
            start = end + 1

        log.info("Parallel download: %d bytes, %d chunks of %d KB",
                 total_size, len(ranges) + 1, chunk_size // 1024)

        # Concurrency-limited parallel fetch
        sem = asyncio.Semaphore(max_parallel)
        progress_lock = asyncio.Lock()
        completed_chunks = 1  # first range probe already succeeded
        completed_bytes = len(resp_body)
        last_progress_log = time.perf_counter()
        total_chunks = len(ranges) + 1
        total_bytes = total_size

        async def fetch_range(s, e, max_tries: int = 3):
            nonlocal completed_chunks, completed_bytes, last_progress_log
            async with sem:
                rh_base = dict(headers) if headers else {}
                rh_base["Range"] = f"bytes={s}-{e}"
                payload = self._build_payload("GET", url, rh_base, b"")
                expected = e - s + 1
                last_err = None
                for attempt in range(max_tries):
                    try:
                        raw = await self._relay_payload_h1(payload)
                        chunk_status, chunk_headers, chunk_body = split_raw_response(raw)
                        err = validate_range_response(
                            chunk_status, chunk_headers, chunk_body,
                            s, e, total_size,
                        )
                        if err is None:
                            now = time.perf_counter()
                            async with progress_lock:
                                completed_chunks += 1
                                completed_bytes += len(chunk_body)
                                should_log = (
                                    completed_chunks == total_chunks
                                    or (now - last_progress_log) >= 5.0
                                )
                                if should_log:
                                    elapsed = max(0.001, now - t0)
                                    speed_bps = completed_bytes / elapsed
                                    log.info(
                                        "Parallel download progress: %s [%d/%d chunks]",
                                        progress_line(
                                            elapsed=elapsed,
                                            done=completed_bytes,
                                            total=total_bytes,
                                            speed_bytes_per_sec=speed_bps,
                                        ),
                                        completed_chunks, total_chunks,
                                    )
                                    last_progress_log = now
                            return chunk_body
                        last_err = err
                    except Exception as e_:
                        last_err = repr(e_)
                    log.warning("Range %d-%d retry %d/%d: %s",
                                s, e, attempt + 1, max_tries, last_err)
                    await asyncio.sleep(0.3 * (attempt + 1))
                raise RuntimeError(
                    f"chunk {s}-{e} failed after {max_tries} tries: {last_err}"
                )

        t0 = asyncio.get_running_loop().time()
        results = await asyncio.gather(
            *[fetch_range(s, e) for s, e in ranges],
            return_exceptions=True,
        )
        elapsed = asyncio.get_running_loop().time() - t0

        # Assemble full body
        parts = [resp_body]
        for i, r in enumerate(results):
            if isinstance(r, Exception):
                log.error("Range chunk %d failed: %s", i, r)
                return error_response(502, f"Parallel download failed: {r}")
            parts.append(r)

        full_body = b"".join(parts)
        kbs = (len(full_body) / 1024) / elapsed if elapsed > 0 else 0
        log.info(
            "Parallel download complete: %s",
            progress_line(
                elapsed=elapsed,
                done=len(full_body),
                total=len(full_body),
                speed_bytes_per_sec=kbs * 1024,
            ),
        )

        # Return as 200 OK (client sent a normal GET)
        result = f"HTTP/1.1 200 OK\r\n"
        skip = {"transfer-encoding", "connection", "keep-alive",
                "content-length", "content-encoding", "content-range"}
        for k, v in resp_hdrs.items():
            if k.lower() not in skip:
                result += f"{k}: {v}\r\n"
        result += f"Content-Length: {len(full_body)}\r\n"
        result += "\r\n"
        return result.encode() + full_body

    async def stream_parallel_download(self, url: str, headers: dict,
                                       writer,
                                       *,
                                       chunk_size: int = 512 * 1024,
                                       max_parallel: int = 8,
                                       max_chunks: int = 256,
                                       min_size: int = 0) -> bool:
        """Stream a large range-capable download to the client incrementally.

        Returns False when the target should fall back to the normal relay
        path (for example no range support or the file is too small).
        Returns True once this method has taken ownership of the client
        response, even if the stream later aborts.
        """
        first_resp = await self._range_probe(url, headers, 0, chunk_size - 1)

        status, resp_hdrs, resp_body = split_raw_response(first_resp)
        if status != 206:
            log.info(
                "Streaming download fallback: initial probe returned %s for %s",
                status, url[:80],
            )
            return False

        parsed_range = parse_content_range(resp_hdrs.get("content-range", ""))
        if not parsed_range:
            log.info(
                "Streaming download fallback: missing/invalid Content-Range for %s",
                url[:80],
            )
            return False
        first_start, first_end, total_size = parsed_range
        first_err = validate_range_response(
            status, resp_hdrs, resp_body, first_start, first_end, total_size,
        )
        if first_start != 0 or first_err:
            log.info(
                "Streaming download fallback: invalid first range (%s) for %s",
                first_err or f"start={first_start}",
                url[:80],
            )
            return False
        if min_size > 0 and total_size < min_size:
            log.info(
                "Streaming download fallback: file too small (%d < %d) for %s",
                total_size, min_size, url[:80],
            )
            return False
        if max_chunks > 0:
            required_chunk_size = max(
                chunk_size,
                (total_size + max_chunks - 1) // max_chunks,
            )
            if required_chunk_size != chunk_size:
                log.info(
                    "Parallel download tuning: chunk size raised from %d KB to %d KB "
                    "to keep request count under %d",
                    chunk_size // 1024,
                    required_chunk_size // 1024,
                    max_chunks,
                )
                chunk_size = required_chunk_size

        if total_size <= chunk_size or len(resp_body) >= total_size:
            writer.write(self._render_streaming_headers(resp_hdrs, total_size))
            writer.write(resp_body)
            await writer.drain()
            return True

        ranges = []
        start = len(resp_body)
        while start < total_size:
            end = min(start + chunk_size - 1, total_size - 1)
            ranges.append((start, end))
            start = end + 1

        log.info("Parallel streaming download: %d bytes, %d chunks of %d KB",
                 total_size, len(ranges) + 1, chunk_size // 1024)

        temp_file = tempfile.TemporaryFile(prefix="mhrvpn_dl_")
        file_lock = asyncio.Lock()
        sem = asyncio.Semaphore(max_parallel)
        cancel_event = asyncio.Event()
        tasks: list[asyncio.Task] = []
        ready = [asyncio.Event() for _ in ranges]
        errors: list[Exception | None] = [None for _ in ranges]
        delivered_chunks = 1
        delivered_bytes = len(resp_body)
        total_chunks = len(ranges) + 1
        last_progress_log = time.perf_counter()
        t0 = time.perf_counter()

        async def _write_progress(force: bool = False) -> None:
            nonlocal last_progress_log
            now = time.perf_counter()
            if not force and (now - last_progress_log) < 5.0:
                return
            elapsed = max(0.001, now - t0)
            speed_bps = delivered_bytes / elapsed
            log.info(
                "Parallel download progress: %s [%d/%d chunks]",
                progress_line(
                    elapsed=elapsed,
                    done=delivered_bytes,
                    total=total_size,
                    speed_bytes_per_sec=speed_bps,
                ),
                delivered_chunks, total_chunks,
            )
            last_progress_log = now

        async def fetch_range(index: int, start_off: int, end_off: int,
                              max_tries: int = 3) -> None:
            async with sem:
                base_headers = dict(headers) if headers else {}
                base_headers["Range"] = f"bytes={start_off}-{end_off}"
                payload = self._build_payload("GET", url, base_headers, b"")
                expected = end_off - start_off + 1
                last_err = "unknown"
                try:
                    for attempt in range(max_tries):
                        if cancel_event.is_set():
                            return
                        try:
                            raw = await self._relay_payload_h1(payload)
                            chunk_status, chunk_headers, chunk_body = split_raw_response(raw)
                            err = validate_range_response(
                                chunk_status, chunk_headers, chunk_body,
                                start_off, end_off, total_size,
                            )
                            if err is None:
                                async with file_lock:
                                    await asyncio.to_thread(
                                        spool_write, temp_file, start_off, chunk_body,
                                    )
                                ready[index].set()
                                return
                            last_err = err
                        except Exception as exc:
                            last_err = repr(exc)
                        if cancel_event.is_set():
                            return
                        log.warning("Range %d-%d retry %d/%d: %s",
                                    start_off, end_off, attempt + 1, max_tries, last_err)
                        await asyncio.sleep(0.3 * (attempt + 1))
                    errors[index] = RuntimeError(
                        f"chunk {start_off}-{end_off} failed after {max_tries} tries: {last_err}"
                    )
                    ready[index].set()
                except asyncio.CancelledError:
                    raise

        try:
            writer.write(self._render_streaming_headers(resp_hdrs, total_size))
            writer.write(resp_body)
            await writer.drain()

            for index, (start_off, end_off) in enumerate(ranges):
                tasks.append(asyncio.create_task(fetch_range(index, start_off, end_off)))

            for index, (start_off, end_off) in enumerate(ranges):
                await ready[index].wait()
                if errors[index] is not None:
                    raise errors[index]
                expected = end_off - start_off + 1
                async with file_lock:
                    chunk = await asyncio.to_thread(
                        spool_read, temp_file, start_off, expected,
                    )
                if len(chunk) != expected:
                    raise RuntimeError(
                        f"spooled chunk {start_off}-{end_off} was truncated "
                        f"({len(chunk)}/{expected} B)"
                    )
                writer.write(chunk)
                await writer.drain()
                delivered_chunks += 1
                delivered_bytes += len(chunk)
                await _write_progress(force=(index == len(ranges) - 1))

            elapsed = max(0.001, time.perf_counter() - t0)
            log.info(
                "Parallel streaming download complete: %s",
                progress_line(
                    elapsed=elapsed,
                    done=total_size,
                    total=total_size,
                    speed_bytes_per_sec=total_size / elapsed,
                ),
            )
            return True
        except (ConnectionError, BrokenPipeError, TimeoutError) as exc:
            log.info("Parallel download cancelled by client: %s", exc)
            cancel_event.set()
            return True
        except Exception as exc:
            self._mark_stream_download_failure(url, str(exc))
            log.error("Parallel streaming download failed (%s): %s", url[:60], exc)
            cancel_event.set()
            try:
                if not writer.is_closing():
                    writer.close()
            except Exception:
                pass
            return True
        finally:
            cancel_event.set()
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            temp_file.close()

    @staticmethod
    def _rewrite_206_to_200(raw: bytes) -> bytes:
        """Rewrite a 206 Partial Content response to 200 OK.

        Used when we probed with a synthetic Range header but the client
        never asked for one. Handing a 206 back to the browser for a plain
        GET breaks XHR/fetch on sites like x.com and Cloudflare challenges
        (they see it as an aborted/partial response). We drop the
        Content-Range header and set Content-Length to the body size.
        """
        sep = b"\r\n\r\n"
        if sep not in raw:
            return raw
        header_section, body = raw.split(sep, 1)
        lines = header_section.decode(errors="replace").split("\r\n")
        if not lines:
            return raw
        # Replace status line
        first = lines[0]
        if " 206" in first:
            lines[0] = first.replace(" 206 Partial Content", " 200 OK")\
                             .replace(" 206", " 200 OK")
        # Drop Content-Range and recalculate Content-Length
        filtered = [lines[0]]
        for ln in lines[1:]:
            low = ln.lower()
            if low.startswith("content-range:"):
                continue
            if low.startswith("content-length:"):
                continue
            filtered.append(ln)
        filtered.append(f"Content-Length: {len(body)}")
        return ("\r\n".join(filtered) + "\r\n\r\n").encode() + body

    # Headers that must never be forwarded to the upstream server because
    # they expose the user's real IP address or internal network topology.
    # Defense-in-depth: Code.gs SKIP_HEADERS strips a subset of these too,
    # but stripping client-side also saves payload bandwidth (quota).
    _STRIP_HEADERS: frozenset = frozenset({
        "accept-encoding",            # Apps Script auto-decompresses gzip only
        # Standard RFC 7239 / nginx leak vectors
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-real-ip",
        "x-original-forwarded-for",
        "forwarded",
        "via",
        # CDN-injected client IP headers — common when users sit behind a
        # secondary proxy/VPN (Cloudflare WARP, corporate gateway, etc.).
        "cf-connecting-ip",           # Cloudflare
        "cf-connecting-ipv6",
        "cf-pseudo-ipv4",
        "true-client-ip",             # Cloudflare Enterprise / Akamai
        "fastly-client-ip",           # Fastly
        "x-client-ip",                # Akamai / generic
        "x-cluster-client-ip",        # GCP / k8s ingress
        "x-azure-clientip",           # Azure Front Door
        "x-azure-socketip",
        "x-original-host",
        # Proxy-only metadata that should never reach origin
        "proxy-authorization",
        "proxy-connection",
    })

    def _build_payload(self, method, url, headers, body):
        """Build the JSON relay payload dict."""
        payload = {
            "m": method,
            "u": url,
            # Let the browser/app see origin redirects and cookies directly.
            "r": False,
        }
        if headers:
            # Strip headers that would leak the user's real IP or expose
            # internal proxy metadata to the upstream destination server.
            filt = {k: v for k, v in headers.items()
                    if k.lower() not in self._STRIP_HEADERS}
            payload["h"] = filt if filt else headers
        if body:
            payload["b"] = base64.b64encode(body).decode()
            ct = headers.get("Content-Type") or headers.get("content-type")
            if ct:
                payload["ct"] = ct
        return payload

    # ── Padding for post-TLS shape obfuscation ──────────────────────
    # Iran's DPI does packet-size analysis (see constants.py: "16 KB shape
    # blocked"). Rounding payload sizes up to 4 KB buckets means similar
    # GETs from different sites all land at the same on-wire size class,
    # defeating the cheaper post-TLS shape attack. Code.gs ignores unknown
    # JSON fields, so the "_p" pad is invisible server-side.
    _PADDING_BUCKET_BYTES = 4096
    _PADDING_FIELD_OVERHEAD = 8  # bytes of JSON syntax for `,"_p":"..."`
    # Reusable null-byte pad alphabet — base64-safe printable chars only,
    # so the JSON encoder doesn't have to escape any of them.
    _PADDING_ALPHABET = (
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
    )

    @classmethod
    def _pad_to_bucket(cls, json_body: bytes) -> bytes:
        """Round a JSON-encoded body up to the nearest 4 KB bucket.

        Adds a top-level "_p" field of pseudo-random padding. We only pad
        bodies that aren't already an exact multiple of the bucket size,
        and we cap at +20% of the original size so giant uploads (e.g. file
        POSTs) don't pay an unbounded padding tax. The pad goes inside the
        outer object so JSON parses cleanly without any wire-format hack.
        """
        size = len(json_body)
        bucket = cls._PADDING_BUCKET_BYTES
        target = ((size + bucket - 1) // bucket) * bucket
        # Cap padding at 20% of payload to keep large uploads bounded.
        target = min(target, size + max(bucket, size // 5))
        pad_bytes = target - size - cls._PADDING_FIELD_OVERHEAD
        if pad_bytes <= 8:
            return json_body  # not worth the overhead
        # The JSON object ends with `}` — splice padding before it.
        if not json_body.endswith(b"}"):
            return json_body
        alphabet = cls._PADDING_ALPHABET
        pad = "".join(random.choice(alphabet) for _ in range(pad_bytes)).encode()
        # Comma before `"_p"` only if the object isn't empty (`{}`).
        prefix = b',"_p":"' if json_body[-2:] != b"{}" else b'"_p":"'
        return json_body[:-1] + prefix + pad + b'"}'

    def _finalize_payload(self, payload: dict) -> bytes:
        """Add auth + serialize + pad. Single chokepoint for all relay sends."""
        full = dict(payload)
        full["k"] = self.auth_key
        json_body = json.dumps(full).encode()
        return self._pad_to_bucket(json_body)

    @classmethod
    def _is_static_asset_url(cls, url: str) -> bool:
        path = urlparse(url).path.lower()
        # Also match versioned paths like /script.js/v3a4b… or /font.woff2/hash
        return any(path.endswith(ext) or f"{ext}/" in path for ext in cls._STATIC_EXTS)

    @staticmethod
    def _header_value(headers: dict | None, name: str) -> str:
        if not headers:
            return ""
        for key, value in headers.items():
            if key.lower() == name:
                return str(value)
        return ""

    @classmethod
    def _is_stateful_request(cls, method: str, url: str,
                             headers: dict | None, body: bytes) -> bool:
        method = method.upper()
        if method not in {"GET", "HEAD"} or body:
            return True

        # Static assets are safe to batch in parallel as independent requests.
        is_static = cls._is_static_asset_url(url)

        if headers and not is_static:
            # Static assets (.css, .js, .woff2, .png, …) are served the same
            # regardless of cookies — browsers always attach cookies but the
            # server doesn't vary static responses on them.  Only apply
            # header-based stateful checks to non-static URLs.
            for name in ("cookie", "authorization", "proxy-authorization"):
                if cls._header_value(headers, name):
                    return True

            accept = cls._header_value(headers, "accept").lower()
            if "text/html" in accept:
                return True

            fetch_mode = cls._header_value(headers, "sec-fetch-mode").lower()
            if fetch_mode == "navigate":
                return True

            fetch_dest = cls._header_value(headers, "sec-fetch-dest").lower()
            if fetch_dest in {"document", "iframe", "frame"}:
                return True

            # Non-static JSON/API calls are treated as stateful by default.
            if "application/json" in accept:
                return True

        return not is_static

    # ── Batch collector ───────────────────────────────────────────

    async def _batch_submit(self, payload: dict) -> bytes:
        """Submit a request to the batch collector. Returns raw HTTP response."""
        # If batching is disabled, retry enabling it after a cooldown.
        if not self._batch_enabled:
            if (
                self._batch_disabled_at > 0
                and (time.time() - self._batch_disabled_at) >= self._batch_cooldown
            ):
                self._batch_enabled = True
                log.info(
                    "Batch mode re-enabled after %ds cooldown",
                    self._batch_cooldown,
                )
            else:
                return await self._relay_with_retry(payload)

        future = asyncio.get_running_loop().create_future()

        async with self._batch_lock:
            self._batch_pending.append((payload, future))

            if len(self._batch_pending) >= self._batch_max:
                # Batch is full — flush now
                batch = self._batch_pending[:]
                self._batch_pending.clear()
                if self._batch_task and not self._batch_task.done():
                    self._batch_task.cancel()
                self._batch_task = None
                self._spawn(self._batch_send(batch))
            elif self._batch_task is None or self._batch_task.done():
                # First request in a new batch window — start timer
                self._batch_task = self._spawn(self._batch_timer())

        return await future

    async def _batch_timer(self):
        """Two-tier batch window: 5ms micro + 45ms macro.

        Single requests (link clicks) get only 5ms delay.
        Burst traffic (page sub-resources, range chunks) gets a 50ms
        window to accumulate, enabling much larger batches.
        """
        # Tier 1: micro-window — detect if burst or single
        await asyncio.sleep(self._batch_window_micro)
        async with self._batch_lock:
            if len(self._batch_pending) <= 1:
                # Single request — send immediately (only 5ms delay)
                if self._batch_pending:
                    batch = self._batch_pending[:]
                    self._batch_pending.clear()
                    self._batch_task = None
                    self._spawn(self._batch_send(batch))
                return

        # Tier 2: burst detected — wait more to accumulate
        await asyncio.sleep(self._batch_window_macro - self._batch_window_micro)
        async with self._batch_lock:
            if self._batch_pending:
                batch = self._batch_pending[:]
                self._batch_pending.clear()
                self._batch_task = None
                self._spawn(self._batch_send(batch))

    async def _batch_send(self, batch: list):
        """Send a batch of requests. Uses fetchAll for multi, single for one."""
        if len(batch) == 1:
            payload, future = batch[0]
            try:
                result = await self._relay_with_retry(payload)
                if not future.done():
                    future.set_result(result)
            except Exception as e:
                if not future.done():
                    future.set_result(error_response(502, str(e)))
        else:
            log.info("Batch relay: %d requests", len(batch))
            try:
                results = await self._relay_batch([p for p, _ in batch])
                for (_, future), result in zip(batch, results):
                    if not future.done():
                        future.set_result(result)
            except Exception as e:
                log.warning(
                    "Batch relay failed, disabling batch mode for %ds cooldown. "
                    "Error: %s: %s",
                    self._batch_cooldown, type(e).__name__, e or "(no details)",
                )
                self._batch_enabled = False
                self._batch_disabled_at = time.time()
                # Fallback: send individually
                tasks = []
                for payload, future in batch:
                    tasks.append(self._relay_fallback(payload, future))
                await asyncio.gather(*tasks)

    async def _relay_fallback(self, payload, future):
        """Fallback: relay a single request from a failed batch."""
        try:
            result = await self._relay_with_retry(payload)
            if not future.done():
                future.set_result(result)
        except Exception as e:
            if not future.done():
                future.set_result(error_response(502, str(e)))

    # ── Core relay with retry ─────────────────────────────────────

    async def _relay_with_retry(self, payload: dict) -> bytes:
        """Single relay with one retry on failure. Uses H2 if available."""
        attempts = self._retry_attempts_for_payload(payload)
        # Fan-out: race N Apps Script instances when enabled and H2 is up.
        # Cuts tail latency when one container is slow/cold. Only kicks in
        # if multiple script IDs are configured and the H2 transport is live.
        if (attempts > 1
                and self._parallel_relay > 1
                and len(self._script_ids) > 1
                and self._h2_available()):
            try:
                result = await asyncio.wait_for(
                    self._relay_fanout(payload), timeout=self._relay_timeout,
                )
                self._record_h2_success()
                return result
            except Exception as e:
                self._record_h2_failure(e)
                log.debug("Fan-out relay failed (%s), falling back", e)
                # fall through to single-path logic below

        # Try HTTP/2 first — much faster (multiplexed, no pool checkout)
        if self._h2_available():
            for attempt in range(attempts):
                try:
                    result = await asyncio.wait_for(
                        self._relay_single_h2(payload), timeout=self._relay_timeout
                    )
                    self._record_h2_success()
                    return result
                except Exception as e:
                    self._record_h2_failure(e)
                    if attempt < attempts - 1:
                        log.debug("H2 relay failed (%s), reconnecting", e)
                        try:
                            await self._h2.reconnect()
                            # Do NOT record success here — only a successful relay
                            # response proves the connection works.  Recording
                            # success after reconnect was resetting the failure
                            # streak and causing an infinite reconnect storm.
                        except Exception as reconnect_exc:
                            self._record_h2_failure(reconnect_exc)
                            log.warning("H2 reconnect failed, falling back to H1")
                            break
                    else:
                        # Last H2 attempt failed — fall through to H1 rather
                        # than raising here, which would bypass H1 entirely.
                        log.debug("H2 relay failed on final attempt (%s), "
                                  "falling back to H1", e)
                        break

        # HTTP/1.1 fallback (pool-based)
        async with self._semaphore:
            for attempt in range(attempts):
                try:
                    return await asyncio.wait_for(
                        self._relay_single(payload), timeout=self._relay_timeout
                    )
                except Exception as e:
                    if attempt < attempts - 1:
                        log.debug("Relay attempt %d failed (%s: %s), retrying",
                                  attempt + 1,
                                  type(e).__name__, e)
                        await self._flush_pool()
                    else:
                        raise

    async def _relay_fanout(self, payload: dict) -> bytes:
        """Fire the same relay against N distinct script IDs in parallel.

        Returns the first successful response; cancels the rest as soon as
        one finishes. Any script that raises or loses the race AND later
        fails individually is blacklisted for SCRIPT_BLACKLIST_TTL.
        """
        host_key = self._host_key(payload.get("u"))
        sids = self._pick_fanout_sids(host_key)
        if len(sids) <= 1:
            # Nothing to race against (e.g. all others blacklisted)
            return await self._relay_single_h2_with_sid(payload, sids[0])

        tasks = {
            asyncio.create_task(
                self._relay_single_h2_with_sid(payload, sid)
            ): sid
            for sid in sids
        }
        winner_result: bytes | None = None
        winner_exc: BaseException | None = None
        pending = set(tasks.keys())
        try:
            while pending:
                done, pending = await asyncio.wait(
                    pending, return_when=asyncio.FIRST_COMPLETED,
                )
                for t in done:
                    sid = tasks[t]
                    exc = t.exception()
                    if exc is None:
                        winner_result = t.result()
                        return winner_result
                    # This racer failed — blacklist and keep waiting for others
                    self._blacklist_sid(sid, reason=type(exc).__name__)
                    winner_exc = exc
            # All racers failed
            if winner_exc is not None:
                raise winner_exc
            raise RuntimeError("fan-out relay: all racers failed")
        finally:
            for t in pending:
                t.cancel()
            # Drain cancelled tasks so they don't log warnings
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

    async def _relay_single_h2(self, payload: dict) -> bytes:
        """Execute a relay through HTTP/2 multiplexing.

        Uses the shared H2 connection — no pool checkout needed.
        Many concurrent calls all share one TLS connection.
        """
        json_body = self._finalize_payload(payload)

        sid = self._script_id_for_key(self._host_key(payload.get("u")))
        path = self._exec_path_for_sid(sid)
        self._record_execution(sid)

        status, headers, body = await self._h2.request(
            method="POST", path=path, host=self.http_host,
            headers={"content-type": "application/json"},
            body=json_body,
        )

        return self._parse_relay_response_for_sid(body, sid)

    async def _relay_single_h2_with_sid(self, payload: dict,
                                        sid: str) -> bytes:
        """Execute an H2 relay pinned to a specific Apps Script deployment.

        Used by `_relay_fanout` to race multiple script IDs in parallel.
        Mirrors `_relay_single_h2` but ignores the stable-hash routing.
        """
        json_body = self._finalize_payload(payload)

        path = self._exec_path_for_sid(sid)
        self._record_execution(sid)

        status, headers, body = await self._h2.request(
            method="POST", path=path, host=self.http_host,
            headers={"content-type": "application/json"},
            body=json_body,
        )

        return self._parse_relay_response_for_sid(body, sid)

    def _parse_relay_response_for_sid(self, body: bytes, sid: str) -> bytes:
        """Parse a relay response, inspecting it for quota / auth / deploy
        errors that should drive the SID-routing layer.

        On quota: blacklist the SID until the next UTC reset (Q2=b policy).
        On auth/deploy: blacklist briefly — the user almost certainly has a
        config bug that retries won't fix, so we don't keep hammering.
        On other errors: pass through unchanged; the friendly-message
        formatter in parse_relay_response handles user-facing logging.
        """
        text = body.decode(errors="replace").strip()
        if not text:
            return parse_relay_response(body, self._max_response_body_bytes)
        data = load_relay_json(text)
        if isinstance(data, dict) and "e" in data:
            # Newer Code.gs versions tag errors with `kind` server-side, so
            # the client doesn't need to match locale-specific text patterns.
            # Old deployments that don't emit `kind` fall back to the text
            # classifier — graceful migration without breaking either side.
            server_kind = str(data.get("kind") or "")
            valid_kinds = (ERROR_KIND_QUOTA, ERROR_KIND_AUTH, ERROR_KIND_DEPLOY,
                           ERROR_KIND_UNKNOWN)
            if server_kind in valid_kinds and server_kind != ERROR_KIND_UNKNOWN:
                kind = server_kind
            else:
                kind = classify_relay_error_kind(str(data["e"]))
            if kind == ERROR_KIND_QUOTA:
                self._mark_sid_quota(sid)
            elif kind in (ERROR_KIND_AUTH, ERROR_KIND_DEPLOY):
                self._blacklist_sid(sid, reason=kind)
            # data is already parsed — skip the redundant decode in
            # parse_relay_response by going straight to parse_relay_json.
            return parse_relay_json(data, self._max_response_body_bytes)
        if data is None:
            # Apps Script returned non-JSON HTML. This happens when the
            # platform itself rejects the request (account-level quota,
            # auth lapse, deployment archived) — Code.gs never runs, so
            # there's no `{"e": "..."}` envelope to inspect. Use the
            # dedicated HTML classifier (narrow markers only — bare
            # tokens like "deployment" appear all over Google product
            # page chrome and would false-match the JSON-envelope set).
            kind = classify_html_error_kind(text)
            if kind == ERROR_KIND_QUOTA:
                self._mark_sid_quota(sid)
                return error_response(502, friendly_message_for_kind(kind))
            if kind in (ERROR_KIND_AUTH, ERROR_KIND_DEPLOY):
                self._blacklist_sid(sid, reason=kind)
                return error_response(502, friendly_message_for_kind(kind))
            # Unknown HTML payload — give the user an actionable hint
            # instead of dumping a chunk of HTML chrome.
            return error_response(
                502,
                "Apps Script returned a non-JSON HTML page (likely an "
                "account-level quota or auth issue). Check that the "
                "deployment is still active and that the owning Google "
                "account has not been rate-limited. First 200 bytes of "
                f"the response: {text[:200]}",
            )
        return parse_relay_response(body, self._max_response_body_bytes)

    def _mark_sid_quota(self, sid: str) -> None:
        """Blacklist a SID for quota and pin its execution count at the cap.

        Used by both JSON-envelope (`{"e": "..."}`) and raw-HTML detection
        paths so both routes converge on the same accounting state.
        """
        self._blacklist_sid(sid, reason="quota")
        self._exec_per_sid[sid] = max(
            self._exec_per_sid.get(sid, 0),
            self._daily_quota_limit,
        )

    async def _relay_single(self, payload: dict) -> bytes:
        """Execute a single relay POST → redirect → parse."""
        json_body = self._finalize_payload(payload)

        sid = self._script_id_for_key(self._host_key(payload.get("u")))
        path = self._exec_path_for_sid(sid)
        reader, writer, created = await self._acquire()

        try:
            request = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: {self.http_host}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(json_body)}\r\n"
                f"Accept-Encoding: gzip\r\n"
                f"Connection: keep-alive\r\n"
                f"\r\n"
            )
            writer.write(request.encode() + json_body)
            await writer.drain()
            self._record_execution(sid)

            status, resp_headers, resp_body = await read_http_response(reader, max_bytes=self._max_response_body_bytes)

            # Follow redirect chain on the SAME connection
            for _ in range(5):
                if status not in (301, 302, 303, 307, 308):
                    break
                location = resp_headers.get("location")
                if not location:
                    break

                parsed = urlparse(location)
                rpath = parsed.path + ("?" + parsed.query if parsed.query else "")
                if status in (307, 308):
                    redirect_method = "POST"
                    redirect_body = json_body
                else:
                    redirect_method = "GET"
                    redirect_body = b""
                request_lines = [
                    f"{redirect_method} {rpath} HTTP/1.1",
                    f"Host: {parsed.netloc}",
                    "Accept-Encoding: gzip",
                    "Connection: keep-alive",
                ]
                if redirect_body:
                    request_lines.append(f"Content-Length: {len(redirect_body)}")
                request = "\r\n".join(request_lines) + "\r\n\r\n"
                writer.write(request.encode() + redirect_body)
                await writer.drain()
                status, resp_headers, resp_body = await read_http_response(reader, max_bytes=self._max_response_body_bytes)

            await self._release(reader, writer, created)
            return self._parse_relay_response_for_sid(resp_body, sid)

        except Exception:
            try:
                writer.close()
            except Exception:
                pass
            raise

    async def _relay_batch(self, payloads: list[dict]) -> list[bytes]:
        """Send multiple requests in one POST using Apps Script fetchAll."""
        batch_payload = {
            "q": payloads,
        }
        # Reuse the single-payload chokepoint so batches get the same auth
        # injection + size-bucket padding treatment (defends post-TLS shape
        # analysis on the batch endpoint just as on singles).
        json_body = self._finalize_payload(batch_payload)
        sid = self._script_id_for_key(
            self._host_key(payloads[0].get("u") if payloads else None)
        )
        path = self._exec_path_for_sid(sid)

        # Try HTTP/2 first
        if self._h2_available():
            try:
                self._record_execution(sid)
                status, headers, body = await asyncio.wait_for(
                    self._h2.request(
                        method="POST", path=path, host=self.http_host,
                        headers={"content-type": "application/json"},
                        body=json_body,
                    ),
                    timeout=30,
                )
                self._record_h2_success()
                return self._parse_batch_body(body, payloads, sid=sid)
            except Exception as e:
                self._record_h2_failure(e)
                log.debug("H2 batch failed (%s), falling back to H1", e)

        # HTTP/1.1 fallback
        async with self._semaphore:
            reader, writer, created = await self._acquire()
            try:
                request = (
                    f"POST {path} HTTP/1.1\r\n"
                    f"Host: {self.http_host}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {len(json_body)}\r\n"
                    f"Accept-Encoding: gzip\r\n"
                    f"Connection: keep-alive\r\n"
                    f"\r\n"
                )
                writer.write(request.encode() + json_body)
                await writer.drain()
                self._record_execution(sid)

                status, resp_headers, resp_body = await read_http_response(reader, max_bytes=self._max_response_body_bytes)

                # Follow redirects
                for _ in range(5):
                    if status not in (301, 302, 303, 307, 308):
                        break
                    location = resp_headers.get("location")
                    if not location:
                        break
                    parsed = urlparse(location)
                    rpath = parsed.path + ("?" + parsed.query if parsed.query else "")
                    if status in (307, 308):
                        redirect_method = "POST"
                        redirect_body = json_body
                    else:
                        redirect_method = "GET"
                        redirect_body = b""
                    request_lines = [
                        f"{redirect_method} {rpath} HTTP/1.1",
                        f"Host: {parsed.netloc}",
                        "Accept-Encoding: gzip",
                        "Connection: keep-alive",
                    ]
                    if redirect_body:
                        request_lines.append(f"Content-Length: {len(redirect_body)}")
                    request = "\r\n".join(request_lines) + "\r\n\r\n"
                    writer.write(request.encode() + redirect_body)
                    await writer.drain()
                    status, resp_headers, resp_body = await read_http_response(reader, max_bytes=self._max_response_body_bytes)

                await self._release(reader, writer, created)

            except Exception:
                try:
                    writer.close()
                except Exception:
                    pass
                raise

        return self._parse_batch_body(resp_body, payloads, sid=sid)

    def _parse_batch_body(self, resp_body: bytes,
                          payloads: list[dict],
                          sid: str | None = None) -> list[bytes]:
        """Parse a batch response body into individual results.

        When `sid` is provided, top-level Apps Script errors (the whole batch
        failed at the script layer, not per-item) drive the same blacklist
        decisions as the single-relay path so quota exhaustion immediately
        retires the deployment instead of poisoning the next batch too.
        """
        text = resp_body.decode(errors="replace").strip()
        # Apps Script can wrap JSON inside an HTML shell; reuse the same
        # robust loader used by single-response parsing.
        data = load_relay_json(text)
        if not data:
            raise RuntimeError(f"Bad batch response: {text[:200]}")

        if "e" in data:
            if sid:
                kind = classify_relay_error_kind(str(data["e"]))
                if kind == ERROR_KIND_QUOTA:
                    self._blacklist_sid(sid, reason="quota")
                    self._exec_per_sid[sid] = max(
                        self._exec_per_sid.get(sid, 0),
                        self._daily_quota_limit,
                    )
                elif kind in (ERROR_KIND_AUTH, ERROR_KIND_DEPLOY):
                    self._blacklist_sid(sid, reason=kind)
            raise RuntimeError(f"Batch error: {data['e']}")

        items = data.get("q", [])
        if len(items) != len(payloads):
            raise RuntimeError(
                f"Batch size mismatch: {len(items)} vs {len(payloads)}"
            )

        results = []
        for item in items:
            results.append(parse_relay_json(item, self._max_response_body_bytes))
        return results

