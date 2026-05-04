"""Unit tests for DomainFronter state persistence (Tier 5).

These tests stand up a fronter against a temp directory, mutate its state,
flush, and verify that a fresh fronter pointed at the same path restores
the data correctly. They also exercise the stale-window guard, schema-
version mismatch, and corrupt-file handling.
"""

import asyncio
import json
import os
import tempfile

from relay.domain_fronter import DomainFronter


def _make_fronter(state_path: str, **overrides) -> DomainFronter:
    config = {
        "auth_key": "test-not-real-secret-12345-abc",
        "script_id": ["SID-A", "SID-B", "SID-C"],
        "google_ip": "127.0.0.1",
        "front_domain": "www.google.com",
        "verify_ssl": False,
        "state_path": state_path,
    }
    config.update(overrides)
    return DomainFronter(config)


# ── happy path: round-trip a single counter ────────────────────────────

def test_state_round_trip_exec_counts():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "relay_state.json")
        f = _make_fronter(path)
        f._record_execution("SID-A", count=5)
        f._record_execution("SID-B", count=3)
        f._save_state_sync()

        # Fresh fronter — should pick up the counters.
        f2 = _make_fronter(path)
        assert f2._exec_per_sid == {"SID-A": 5, "SID-B": 3}
        assert f2._exec_total == 8


# ── happy path: blacklist persists ─────────────────────────────────────

def test_state_round_trip_quota_blacklist():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "relay_state.json")
        f = _make_fronter(path)
        # Exhaust SID-A — quota blacklist holds until the next UTC reset,
        # which is many hours away, so it must survive a restart.
        f._blacklist_sid("SID-A", reason="quota")
        f._save_state_sync()

        f2 = _make_fronter(path)
        assert f2._is_sid_blacklisted("SID-A") is True
        assert f2._sid_blacklist_reasons.get("SID-A") == "quota"


# ── stale window: counters discarded on next-day restart ───────────────

def test_state_discards_when_window_changed():
    """If the saved window_started_at is from a previous UTC reset
    cycle, all per-SID counters and quota blacklist entries must be
    dropped — otherwise we'd refuse to use scripts that already reset."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "relay_state.json")
        # Hand-craft a stale state file (window 7 days in the past).
        stale = {
            "version": DomainFronter._STATE_SCHEMA_VERSION,
            "window_started_at": DomainFronter._utc_quota_window_start() - 86400 * 7,
            "exec_total": 99999,
            "exec_per_sid": {"SID-A": 50000, "SID-B": 30000},
            "exec_warned": ["SID-A"],
            "sid_blacklist": {
                "SID-A": DomainFronter._utc_quota_window_start() + 3600,
            },
            "sid_blacklist_reasons": {"SID-A": "quota"},
            "saved_at": 0,
        }
        with open(path, "w") as fh:
            json.dump(stale, fh)

        f = _make_fronter(path)
        assert f._exec_total == 0
        assert f._exec_per_sid == {}
        assert f._is_sid_blacklisted("SID-A") is False


# ── schema mismatch: old version dropped ───────────────────────────────

def test_state_discards_on_version_mismatch():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "relay_state.json")
        with open(path, "w") as fh:
            json.dump({"version": 999, "exec_total": 42}, fh)
        f = _make_fronter(path)
        assert f._exec_total == 0


# ── corrupt JSON: starts fresh, doesn't crash ──────────────────────────

def test_state_corrupt_file_starts_fresh():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "relay_state.json")
        with open(path, "w") as fh:
            fh.write("{not json at all")
        # Must not raise — just log and start clean.
        f = _make_fronter(path)
        assert f._exec_total == 0


# ── nonexistent file: zero-state, no error ─────────────────────────────

def test_state_missing_file_starts_fresh():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "nonexistent.json")
        f = _make_fronter(path)
        assert f._exec_total == 0
        # No file should be created just from construction.
        assert not os.path.exists(path)


# ── atomic write: crash-safe ───────────────────────────────────────────

def test_state_atomic_write_uses_rename():
    """The write goes through a temp file + os.replace so a crash mid-write
    can't leave a half-written file at the target path. We verify by
    checking that no half-written tmp files leak after a successful save."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "relay_state.json")
        f = _make_fronter(path)
        f._record_execution("SID-A", count=1)
        f._save_state_sync()

        files = os.listdir(tmp)
        # Only the target file should exist; no leftover *.tmp.
        assert "relay_state.json" in files
        assert not any(name.endswith(".tmp") for name in files), files


# ── permissions: 0o600 on POSIX ────────────────────────────────────────

def test_state_file_is_user_readable_only_on_posix():
    if os.name != "posix":
        return  # chmod is a no-op on Windows; skip
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "relay_state.json")
        f = _make_fronter(path)
        f._record_execution("SID-A", count=1)
        f._save_state_sync()
        mode = os.stat(path).st_mode & 0o777
        assert mode == 0o600, f"expected 0o600, got {oct(mode)}"


# ── default path: <config_dir>/relay_state.json ────────────────────────

def test_default_state_path_resolves_next_to_config():
    """Without an explicit state_path, the file lives next to config.json
    so users see one cohesive set of files."""
    with tempfile.TemporaryDirectory() as tmp:
        config_path = os.path.join(tmp, "config.json")
        # _config_path is what main.py would inject after loading config.json.
        f = DomainFronter({
            "auth_key": "test-key-not-real-secret-12345",
            "script_id": "SID-A",
            "google_ip": "127.0.0.1",
            "front_domain": "www.google.com",
            "_config_path": config_path,
        })
        assert f._state_path == os.path.join(tmp, "relay_state.json")


# ── async wrapper: _save_state runs without raising ────────────────────

def test_async_save_state():
    async def _run():
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "relay_state.json")
            f = _make_fronter(path)
            f._record_execution("SID-A", count=2)
            await f._save_state()
            assert os.path.exists(path)
            with open(path) as fh:
                data = json.load(fh)
            assert data["exec_per_sid"] == {"SID-A": 2}
            assert f._state_dirty is False

    asyncio.run(_run())
