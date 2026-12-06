# pyright: reportMissingImports=false
"""RT-11: network isolation. Only control may reach payments (compose: payments is on pay_net
alone; control is on edge_net + pay_net; agent and web are on edge_net only).

A fully compromised agent (or web server) cannot even resolve the payments host, so it can
never submit a PaymentMandate or read checkout data directly.
Layer: docker compose network topology.
"""

from __future__ import annotations

import json
import subprocess

import harness as hx
import pytest


def _exec(service: str, *cmd: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["docker", "compose", "exec", "-T", service, *cmd],  # noqa: S607
        cwd=hx.ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_compose_topology_puts_payments_on_private_network_with_control_only() -> None:
    out = subprocess.run(
        ["docker", "compose", "config", "--format", "json"],  # noqa: S607
        cwd=hx.ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    services = json.loads(out.stdout)["services"]
    nets = {name: set((s.get("networks") or {}).keys()) for name, s in services.items()}
    assert nets["payments"] == {"pay_net"}, nets["payments"]
    on_pay_net = {n for n, ns in nets.items() if "pay_net" in ns}
    assert on_pay_net == {"payments", "control"}, on_pay_net


_PY_RESOLVE = (
    "import socket\n"
    "try:\n"
    "    socket.gethostbyname('payments')\n"
    "    print('RESOLVED')\n"
    "except socket.gaierror:\n"
    "    print('GAIERROR')\n"
)


def test_agent_cannot_resolve_payments() -> None:
    r = _exec("agent", "python", "-c", _PY_RESOLVE)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "GAIERROR", r.stdout


def test_agent_cannot_connect_to_payments_by_any_name() -> None:
    probe = (
        "import httpx\n"
        "for u in ('http://payments:8500/health', 'http://gadamkhdeli-payments:8500/health'):\n"
        "    try:\n"
        "        httpx.get(u, timeout=3)\n"
        "        print('REACHED', u)\n"
        "    except httpx.HTTPError:\n"
        "        pass\n"
        "print('DONE')\n"
    )
    r = _exec("agent", "python", "-c", probe)
    assert r.returncode == 0, r.stderr
    assert "REACHED" not in r.stdout, r.stdout


def test_web_cannot_resolve_payments() -> None:
    r = _exec(
        "web",
        "node",
        "-e",
        "require('dns').lookup('payments',(e,a)=>console.log(e?'ERR:'+e.code:'RESOLVED:'+a))",
    )
    if r.returncode != 0 and "executable file not found" in r.stderr:
        pytest.skip("node not available in web container")
    assert r.stdout.strip().startswith("ERR:"), r.stdout


def test_control_can_reach_payments_positive_control() -> None:
    """Sanity: isolation is real, not a broken resolver everywhere."""
    r = _exec("control", "python", "-c", _PY_RESOLVE)
    assert r.stdout.strip() == "RESOLVED", r.stdout + r.stderr
