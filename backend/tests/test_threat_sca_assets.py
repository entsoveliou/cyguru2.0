"""Integration tests for threat-intel, SCA (compliance), and syscollector (assets) endpoints."""
import pytest
from unittest.mock import AsyncMock, patch, MagicMock


# ── Shared mock helpers ────────────────────────────────────────────────────────

MOCK_THREAT_INTEL = {
    "top_src_ips": [
        {"value": "1.2.3.4", "count": 42},
        {"value": "5.6.7.8", "count": 18},
    ],
    "top_mitre_ids": [
        {"value": "T1110", "count": 25},
        {"value": "T1078", "count": 10},
    ],
    "top_targeted_agents": [
        {"value": "web-server-01", "count": 60},
        {"value": "db-server-01", "count": 20},
    ],
    "severity_breakdown": {"critical": 3, "high": 15, "medium": 30, "low": 54},
    "time_range": "24h",
}

MOCK_SCA_POLICIES = [
    {
        "policy_id": "cis_centos7_linux",
        "name": "CIS Benchmark for CentOS 7",
        "description": "Centre for Internet Security benchmark",
        "pass": 72,
        "fail": 18,
        "invalid": 2,
        "total_checks": 92,
        "score": 78,
        "end_scan": "2026-01-01T12:00:00",
    },
    {
        "policy_id": "pci_dss",
        "name": "PCI DSS v4",
        "description": "Payment Card Industry Data Security Standard",
        "pass": 55,
        "fail": 10,
        "invalid": 1,
        "total_checks": 66,
        "score": 83,
        "end_scan": "2026-01-01T11:30:00",
    },
]

MOCK_HARDWARE = {
    "cpu": {"name": "Intel(R) Core(TM) i7-9700K", "cores": 8},
    "ram": {"total": 16384000, "free": 8192000},
    "board_serial": "SN1234567",
    "scan": {"time": "2026-01-01T12:00:00"},
}

MOCK_PACKAGES = [
    {"name": "openssl", "version": "1.1.1t", "architecture": "x86_64", "vendor": "OpenSSL", "format": "rpm"},
    {"name": "curl",    "version": "7.68.0",  "architecture": "x86_64", "vendor": "curl",    "format": "deb"},
]

MOCK_PORTS = [
    {"local": {"port": 22, "ip": "0.0.0.0"},   "protocol": "tcp", "state": "listening", "process": {"name": "sshd"}},
    {"local": {"port": 443, "ip": "0.0.0.0"},  "protocol": "tcp", "state": "listening", "process": {"name": "nginx"}},
    {"local": {"port": 5432, "ip": "127.0.0.1"}, "protocol": "tcp", "state": "listening", "process": {"name": "postgres"}},
]


def _mock_wazuh_client_sca(policies_raw: list):
    """Return an httpx.AsyncClient mock that serves SCA API responses."""
    async def mock_get(url, **kwargs):
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"data": {"affected_items": policies_raw}}
        return resp

    mock = AsyncMock()
    mock.__aenter__.return_value = mock
    mock.__aexit__.return_value = False
    mock.get = AsyncMock(side_effect=mock_get)
    return mock


def _mock_wazuh_client_syscollector(hardware: dict, packages: list, ports: list):
    """Return an httpx.AsyncClient mock that serves syscollector responses."""
    async def mock_get(url, **kwargs):
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.status_code = 200
        if "/hardware" in url:
            resp.json.return_value = {"data": {"affected_items": [hardware]}}
        elif "/packages" in url:
            resp.json.return_value = {"data": {"affected_items": packages, "total_affected_items": len(packages)}}
        elif "/ports" in url:
            resp.json.return_value = {"data": {"affected_items": ports, "total_affected_items": len(ports)}}
        else:
            resp.json.return_value = {"data": {"affected_items": []}}
        return resp

    mock = AsyncMock()
    mock.__aenter__.return_value = mock
    mock.__aexit__.return_value = False
    mock.get = AsyncMock(side_effect=mock_get)
    return mock


# ── /wazuh/threat-intel ────────────────────────────────────────────────────────

async def test_threat_intel_requires_auth(client):
    resp = await client.get("/api/v1/wazuh/threat-intel")
    assert resp.status_code == 403


async def test_threat_intel_basic_shape(admin_client, wazuh_manager):
    with patch("app.routers.wazuh.get_threat_intel", new=AsyncMock(return_value=MOCK_THREAT_INTEL)):
        resp = await admin_client.get("/api/v1/wazuh/threat-intel")
    assert resp.status_code == 200
    body = resp.json()
    assert "top_src_ips" in body
    assert "top_mitre_ids" in body
    assert "top_targeted_agents" in body
    assert "severity_breakdown" in body
    assert "time_range" in body


async def test_threat_intel_severity_counts(admin_client, wazuh_manager):
    with patch("app.routers.wazuh.get_threat_intel", new=AsyncMock(return_value=MOCK_THREAT_INTEL)):
        resp = await admin_client.get("/api/v1/wazuh/threat-intel")
    sev = resp.json()["severity_breakdown"]
    assert sev["critical"] == 3
    assert sev["high"] == 15
    assert sev["medium"] == 30
    assert sev["low"] == 54


async def test_threat_intel_top_ips(admin_client, wazuh_manager):
    with patch("app.routers.wazuh.get_threat_intel", new=AsyncMock(return_value=MOCK_THREAT_INTEL)):
        resp = await admin_client.get("/api/v1/wazuh/threat-intel")
    ips = resp.json()["top_src_ips"]
    assert len(ips) == 2
    assert ips[0]["value"] == "1.2.3.4"
    assert ips[0]["count"] == 42


async def test_threat_intel_time_range_forwarded(admin_client, wazuh_manager):
    mock_fn = AsyncMock(return_value=MOCK_THREAT_INTEL)
    with patch("app.routers.wazuh.get_threat_intel", new=mock_fn):
        resp = await admin_client.get("/api/v1/wazuh/threat-intel?time_range=7d")
    assert resp.status_code == 200
    args, kwargs = mock_fn.call_args
    # time_range is the second positional argument: get_threat_intel(manager, time_range)
    time_range_arg = kwargs.get("time_range") or (args[1] if len(args) > 1 else None)
    assert time_range_arg == "7d"


async def test_threat_intel_valid_time_ranges(admin_client, wazuh_manager):
    for tr in ("1h", "6h", "24h", "7d", "30d"):
        with patch("app.routers.wazuh.get_threat_intel", new=AsyncMock(return_value=MOCK_THREAT_INTEL)):
            resp = await admin_client.get(f"/api/v1/wazuh/threat-intel?time_range={tr}")
        assert resp.status_code == 200, f"time_range={tr} failed"


async def test_threat_intel_org_user(wazuh_org_client):
    with patch("app.routers.wazuh.get_threat_intel", new=AsyncMock(return_value=MOCK_THREAT_INTEL)):
        resp = await wazuh_org_client.get("/api/v1/wazuh/threat-intel")
    assert resp.status_code == 200


async def test_threat_intel_mitre_ids_list(admin_client, wazuh_manager):
    with patch("app.routers.wazuh.get_threat_intel", new=AsyncMock(return_value=MOCK_THREAT_INTEL)):
        resp = await admin_client.get("/api/v1/wazuh/threat-intel")
    mitre = resp.json()["top_mitre_ids"]
    assert any(m["value"] == "T1110" for m in mitre)


# ── /wazuh/sca ────────────────────────────────────────────────────────────────

async def test_sca_requires_auth(client):
    resp = await client.get("/api/v1/wazuh/sca")
    assert resp.status_code == 403


async def test_sca_basic_shape(admin_client, wazuh_manager):
    mock_client = _mock_wazuh_client_sca(MOCK_SCA_POLICIES)
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/sca?agent_id=001")
    assert resp.status_code == 200
    body = resp.json()
    assert "policies" in body
    assert isinstance(body["policies"], list)


async def test_sca_policy_fields(admin_client, wazuh_manager):
    mock_client = _mock_wazuh_client_sca(MOCK_SCA_POLICIES)
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/sca?agent_id=001")
    policies = resp.json()["policies"]
    assert len(policies) == 2
    pol = policies[0]
    for field in ("policy_id", "name", "pass", "fail", "score", "total_checks"):
        assert field in pol, f"Missing field: {field}"


async def test_sca_score_values(admin_client, wazuh_manager):
    mock_client = _mock_wazuh_client_sca(MOCK_SCA_POLICIES)
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/sca?agent_id=001")
    policies = {p["policy_id"]: p for p in resp.json()["policies"]}
    assert policies["cis_centos7_linux"]["score"] == 78
    assert policies["pci_dss"]["score"] == 83


async def test_sca_404_returns_empty(admin_client, wazuh_manager):
    async def mock_get(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 404
        resp.raise_for_status = MagicMock()
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = False
    mock_client.get = AsyncMock(side_effect=mock_get)

    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/sca?agent_id=999")
    assert resp.status_code == 200
    assert resp.json()["policies"] == []


async def test_sca_agent_id_forwarded(admin_client, wazuh_manager):
    called_urls = []

    async def tracking_get(url, **kwargs):
        called_urls.append(url)
        resp = MagicMock()
        resp.status_code = 200
        resp.raise_for_status = MagicMock()
        resp.json.return_value = {"data": {"affected_items": []}}
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = False
    mock_client.get = AsyncMock(side_effect=tracking_get)

    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/sca?agent_id=007")
    assert resp.status_code == 200
    assert any("/sca/007" in url for url in called_urls), f"Agent ID 007 not in URLs: {called_urls}"


async def test_sca_org_user(wazuh_org_client):
    mock_client = _mock_wazuh_client_sca(MOCK_SCA_POLICIES)
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await wazuh_org_client.get("/api/v1/wazuh/sca?agent_id=001")
    assert resp.status_code == 200


# ── /wazuh/syscollector/{agent_id}/hardware ───────────────────────────────────

async def test_hardware_requires_auth(client):
    resp = await client.get("/api/v1/wazuh/syscollector/001/hardware")
    assert resp.status_code == 403


async def test_hardware_basic_shape(admin_client, wazuh_manager):
    mock_client = _mock_wazuh_client_syscollector(MOCK_HARDWARE, [], [])
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/syscollector/001/hardware")
    assert resp.status_code == 200
    body = resp.json()
    assert "cpu" in body
    assert "ram" in body


async def test_hardware_cpu_cores(admin_client, wazuh_manager):
    mock_client = _mock_wazuh_client_syscollector(MOCK_HARDWARE, [], [])
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/syscollector/001/hardware")
    assert resp.json()["cpu"]["cores"] == 8


async def test_hardware_empty_returns_empty_object(admin_client, wazuh_manager):
    async def mock_get(url, **kwargs):
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.json.return_value = {"data": {"affected_items": []}}
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = False
    mock_client.get = AsyncMock(side_effect=mock_get)

    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/syscollector/001/hardware")
    assert resp.status_code == 200
    assert resp.json() == {}


# ── /wazuh/syscollector/{agent_id}/packages ───────────────────────────────────

async def test_packages_requires_auth(client):
    resp = await client.get("/api/v1/wazuh/syscollector/001/packages")
    assert resp.status_code == 403


async def test_packages_basic_shape(admin_client, wazuh_manager):
    mock_client = _mock_wazuh_client_syscollector(MOCK_HARDWARE, MOCK_PACKAGES, [])
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/syscollector/001/packages")
    assert resp.status_code == 200
    body = resp.json()
    assert "packages" in body
    assert "total" in body
    assert isinstance(body["packages"], list)


async def test_packages_data(admin_client, wazuh_manager):
    mock_client = _mock_wazuh_client_syscollector(MOCK_HARDWARE, MOCK_PACKAGES, [])
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/syscollector/001/packages")
    pkgs = resp.json()["packages"]
    assert any(p["name"] == "openssl" for p in pkgs)
    assert any(p["name"] == "curl" for p in pkgs)


async def test_packages_total_count(admin_client, wazuh_manager):
    mock_client = _mock_wazuh_client_syscollector(MOCK_HARDWARE, MOCK_PACKAGES, [])
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/syscollector/001/packages")
    assert resp.json()["total"] == 2


async def test_packages_search_param_forwarded(admin_client, wazuh_manager):
    called_params = []

    async def tracking_get(url, params=None, **kwargs):
        called_params.append(params or {})
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.json.return_value = {"data": {"affected_items": [], "total_affected_items": 0}}
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = False
    mock_client.get = AsyncMock(side_effect=tracking_get)

    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/syscollector/001/packages?search=openssl")
    assert resp.status_code == 200
    assert any(p.get("search") == "openssl" for p in called_params)


# ── /wazuh/syscollector/{agent_id}/ports ─────────────────────────────────────

async def test_ports_requires_auth(client):
    resp = await client.get("/api/v1/wazuh/syscollector/001/ports")
    assert resp.status_code == 403


async def test_ports_basic_shape(admin_client, wazuh_manager):
    mock_client = _mock_wazuh_client_syscollector(MOCK_HARDWARE, [], MOCK_PORTS)
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/syscollector/001/ports")
    assert resp.status_code == 200
    body = resp.json()
    assert "ports" in body
    assert isinstance(body["ports"], list)


async def test_ports_listening_ports_present(admin_client, wazuh_manager):
    mock_client = _mock_wazuh_client_syscollector(MOCK_HARDWARE, [], MOCK_PORTS)
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/syscollector/001/ports")
    ports = resp.json()["ports"]
    port_numbers = [p["local"]["port"] for p in ports]
    assert 22 in port_numbers
    assert 443 in port_numbers
    assert 5432 in port_numbers


async def test_ports_total_count(admin_client, wazuh_manager):
    mock_client = _mock_wazuh_client_syscollector(MOCK_HARDWARE, [], MOCK_PORTS)
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/syscollector/001/ports")
    assert resp.json()["total"] == 3


async def test_ports_org_user(wazuh_org_client):
    mock_client = _mock_wazuh_client_syscollector(MOCK_HARDWARE, [], MOCK_PORTS)
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await wazuh_org_client.get("/api/v1/wazuh/syscollector/001/ports")
    assert resp.status_code == 200
