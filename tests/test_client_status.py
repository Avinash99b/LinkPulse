"""Tests for the `linkpulse status` command and its control-channel query.

The status command opens an authenticated control connection (the shared
secret, no dashboard password) and asks the server for the same
clients/tunnels snapshot its dashboard shows. These tests drive the real
server handlers and the real client status connection on loopback ports.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _linkpulse_harness as H  # noqa: E402
import protocol  # noqa: E402
import dashboard  # noqa: E402
import my_proxy  # noqa: E402


@pytest.fixture
def iso_env(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("LINKPULSE_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LINKPULSE_LOGS_DIR", str(tmp_path / "logs"))
    for name in ("MY_PROXY_TOKEN", "MY_PROXY_SERVER", "MY_PROXY_TLS",
                 "MY_PROXY_CA_CERT", "MY_PROXY_RETRY_INTERVAL"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def _status_args(server, **overrides) -> argparse.Namespace:
    args = argparse.Namespace(
        command="status",
        server=f"127.0.0.1:{server.control_port}",
        token=server.secret,
        state_file=None,
        tls=False,
        ca_cert=None,
        json=False,
        watch=False,
        interval=1.0,
        no_logs=False,
    )
    for key, value in overrides.items():
        setattr(args, key, value)
    return args


# ---------------------------------------------------------------------------
# protocol / parser surface
# ---------------------------------------------------------------------------

def test_status_frame_types_are_distinct_and_bounded():
    assert protocol.FrameType.STATUS_REQUEST != protocol.FrameType.STATUS_RESPONSE
    # The response carries JSON on the control stream and must stay within the
    # control-frame cap enforced by read_frame().
    assert protocol.FrameType.STATUS_RESPONSE in protocol._CONTROL_PAYLOAD_TYPES
    assert my_proxy.FrameType.STATUS_REQUEST == protocol.FrameType.STATUS_REQUEST
    assert my_proxy.FrameType.STATUS_RESPONSE == protocol.FrameType.STATUS_RESPONSE


def test_status_command_parses_with_polling_options():
    parser = my_proxy._build_arg_parser()

    base = parser.parse_args(["status"])
    assert base.command == "status"
    assert base.json is False and base.watch is False
    assert base.interval == 1.0

    fast = parser.parse_args(
        ["status", "--json", "--watch", "--interval", "0.5", "--no-logs",
         "--server", "example.test:9000"])
    assert fast.json is True
    assert fast.watch is True
    assert fast.interval == 0.5
    assert fast.no_logs is True
    assert fast.server == "example.test:9000"


# ---------------------------------------------------------------------------
# server snapshot
# ---------------------------------------------------------------------------

def test_status_reports_connected_tunnels_and_excludes_the_query(iso_env):
    async def _run():
        server = await H.start_server(iso_env)
        backend = await H.HttpBackend("STATUS").start()
        client = None
        client_task = None
        try:
            spec = H.make_spec("http", backend.port, subdomain="status-app")
            client, client_task = await H.start_client(server, iso_env, [spec])
            rt = await H.wait_tunnel_active(client, spec.tunnel_id)

            conn = await my_proxy._StatusConnection.open(
                "127.0.0.1", server.control_port, server.secret)
            try:
                stats = await conn.request(include_logs=True)
            finally:
                await conn.close()

            assert isinstance(stats, dict)
            public = [t["public_address"] for c in stats["clients"]
                      for t in c["tunnels"]]
            assert rt.public_url in public, (rt.public_url, stats["clients"])

            # The read-only query's own session must never be listed as a
            # client/tunnel, even though it shares the machine client_id.
            ids = {c["client_id"] for c in stats["clients"]}
            assert len(ids) == 1, ids
            for c in stats["clients"]:
                assert c["tunnels"], "the query session leaked into the snapshot"
        finally:
            if client is not None and client_task is not None:
                await H.stop_client(client, client_task)
            await backend.stop()
            await server.stop()

    asyncio.run(_run())


def test_status_include_logs_false_omits_log_tail(iso_env):
    async def _run():
        server = await H.start_server(iso_env)
        try:
            conn = await my_proxy._StatusConnection.open(
                "127.0.0.1", server.control_port, server.secret)
            try:
                stats = await conn.request(include_logs=False)
            finally:
                await conn.close()
            assert stats["recent_logs"] == []
            # Explicit omission is not truncation.
            assert stats.get("truncated") is None
        finally:
            await server.stop()

    asyncio.run(_run())


def test_repeated_status_requests_reuse_one_control_session(iso_env):
    """A fast poll loop must not open a new server session per request."""
    async def _run():
        server = await H.start_server(iso_env)
        try:
            conn = await my_proxy._StatusConnection.open(
                "127.0.0.1", server.control_port, server.secret)
            try:
                first = await conn.request(include_logs=False)
                await H.wait_until(lambda: server.ctx.total_sessions() == 1,
                                   timeout=2.0, msg="one status session")
                for _ in range(5):
                    again = await conn.request(include_logs=False)
                    assert again["server_time"] >= first["server_time"]
                    assert server.ctx.total_sessions() == 1
            finally:
                await conn.close()
            await H.wait_until(lambda: server.ctx.total_sessions() == 0,
                               timeout=2.0, msg="status session closed")
        finally:
            await server.stop()

    asyncio.run(_run())


def test_keepalive_survives_an_idle_gap_over_the_heartbeat_timeout(iso_env):
    """A watch session must not be reaped just because --interval is long."""
    async def _run():
        server = await H.start_server(
            iso_env, heartbeat_interval=1, heartbeat_timeout=2)
        try:
            conn = await my_proxy._StatusConnection.open(
                "127.0.0.1", server.control_port, server.secret)
            conn.start_keepalive()
            try:
                # Longer than heartbeat_timeout with no STATUS_REQUEST sent.
                await asyncio.sleep(3.2)
                stats = await conn.request(include_logs=False)
                assert isinstance(stats, dict)
                assert server.ctx.total_sessions() == 1, (
                    "the idle watch session was not kept alive")
            finally:
                await conn.close()
        finally:
            await server.stop()

    asyncio.run(_run())


def test_status_query_sharing_a_live_client_id_keeps_the_live_client(iso_env, capsys):
    """In real use the query reuses the machine client_id. Exclusion must be by
    session, not by client_id, or the live client's tunnels would disappear."""
    shared = "a1" * 16

    async def _run():
        server = await H.start_server(iso_env)
        backend = await H.HttpBackend("SHARED").start()
        client = None
        client_task = None
        try:
            spec = H.make_spec("http", backend.port, subdomain="shared-id")
            client, client_task = await H.start_client(
                server, iso_env, [spec], client_id=shared)
            rt = await H.wait_tunnel_active(client, spec.tunnel_id)

            state_file = iso_env / "shared-state.json"
            state_file.write_text(json.dumps({"client_id": shared}))
            args = _status_args(server, json=True, state_file=str(state_file),
                                no_logs=True)
            await my_proxy._cli_status(args)
            return rt.public_url
        finally:
            if client is not None and client_task is not None:
                await H.stop_client(client, client_task)
            await backend.stop()
            await server.stop()

    public_url = asyncio.run(_run())
    payload = json.loads(capsys.readouterr().out)
    addresses = [t["public_address"] for c in payload["clients"]
                 for t in c["tunnels"]]
    assert public_url in addresses


def test_status_session_is_hidden_from_dashboard_stats(iso_env):
    class _Session:
        status_only = True
        connected_at = 0.0
        tunnels = {}
        streams = {}
        bytes_in = 0
        bytes_out = 0

    class _Ctx:
        def __init__(self):
            self.config = {
                "dashboard_password": "p" * 12,
                "jwt_secret": "j" * 40,
                "wildcard_domain": "tunnel.test",
                "http_only": True,
            }
            self.clients = {"deadbeef": {_Session()}}
            self.start_time = 0.0
            self.recent_logs = []

    stats = dashboard.build_stats(_Ctx())
    assert stats["clients"] == []


# ---------------------------------------------------------------------------
# CLI output
# ---------------------------------------------------------------------------

def test_cli_status_json_is_parseable_and_contains_the_tunnel(iso_env, capsys):
    async def _run():
        server = await H.start_server(iso_env)
        backend = await H.HttpBackend("CLI").start()
        client = None
        client_task = None
        try:
            spec = H.make_spec("http", backend.port, subdomain="cli-status")
            client, client_task = await H.start_client(server, iso_env, [spec])
            rt = await H.wait_tunnel_active(client, spec.tunnel_id)

            args = _status_args(server, json=True, state_file=str(iso_env / "state.json"))
            await my_proxy._cli_status(args)
            return rt.public_url
        finally:
            if client is not None and client_task is not None:
                await H.stop_client(client, client_task)
            await backend.stop()
            await server.stop()

    public_url = asyncio.run(_run())
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    addresses = [t["public_address"] for c in payload["clients"]
                 for t in c["tunnels"]]
    assert public_url in addresses


def test_cli_status_watch_emits_one_json_object_per_poll(iso_env, capsys):
    async def _run():
        server = await H.start_server(iso_env)
        try:
            args = _status_args(server, json=True, watch=True, interval=0.1,
                                no_logs=True)
            task = asyncio.create_task(my_proxy._cli_status(args))
            await asyncio.sleep(0.45)
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        finally:
            await server.stop()

    asyncio.run(_run())
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) >= 2, lines
    for line in lines:
        assert json.loads(line)["clients"] == []


def test_status_subprocess_prints_dashboard_json(iso_env):
    """End-to-end: the real CLI entry point parses `status --json` and prints
    the server's dashboard snapshot."""
    async def _run():
        server = await H.start_server(iso_env)
        backend = await H.HttpBackend("SUB").start()
        client = None
        client_task = None
        try:
            spec = H.make_spec("http", backend.port, subdomain="subproc-status")
            client, client_task = await H.start_client(server, iso_env, [spec])
            rt = await H.wait_tunnel_active(client, spec.tunnel_id)

            env = os.environ.copy()
            env["XDG_CONFIG_HOME"] = str(iso_env / "config")
            env["LINKPULSE_STATE_DIR"] = str(iso_env / "state")
            env["LINKPULSE_LOGS_DIR"] = str(iso_env / "logs")
            for name in ("MY_PROXY_TOKEN", "MY_PROXY_SERVER", "MY_PROXY_TLS",
                         "MY_PROXY_CA_CERT"):
                env.pop(name, None)
            proc = await asyncio.create_subprocess_exec(
                sys.executable, str(H.CLIENT_DIR / "my_proxy.py"),
                "status", "--json", "--no-logs",
                "--server", f"127.0.0.1:{server.control_port}",
                "--token", server.secret,
                "--state-file", str(iso_env / "cli-state.json"),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            out, err = await asyncio.wait_for(proc.communicate(), timeout=20)
            assert proc.returncode == 0, err.decode(errors="replace")
            payload = json.loads(out.decode())
            addresses = [t["public_address"] for c in payload["clients"]
                         for t in c["tunnels"]]
            assert rt.public_url in addresses
            assert payload["recent_logs"] == []
        finally:
            if client is not None and client_task is not None:
                await H.stop_client(client, client_task)
            await backend.stop()
            await server.stop()

    asyncio.run(_run())


def test_print_status_table_shows_public_address(capsys):
    stats = {
        "uptime_seconds": 3661,
        "clients": [{
            "client_id": "abcdef0123456789",
            "bytes_in": 2048,
            "bytes_out": 4096,
            "active_streams": 2,
            "tunnels": [{
                "tunnel_id": "1234567890abcdef",
                "type": "http",
                "mode": "lease",
                "public_address": "https://demo.tunnel.test",
                "connections": 3,
                "bytes_in": 1024,
                "bytes_out": 2048,
            }],
        }],
    }
    my_proxy._print_server_status(stats, "example.test:9000")
    out = capsys.readouterr().out
    assert "https://demo.tunnel.test" in out
    assert "abcdef012345" in out
    assert "lease" in out