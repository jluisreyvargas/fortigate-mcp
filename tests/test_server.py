"""End-to-end tool calls against a simulated FortiOS."""
import asyncio
import json

import httpx
import pytest
from fastmcp import Client

from fortigate_mcp import quirks
from fortigate_mcp.client import DeviceRegistry, FortiOSError
from fortigate_mcp.config import Config, DeviceConfig
from fortigate_mcp.server import create_server
from fastmcp import FastMCP
from fortigate_mcp.tools import monitor

SESSIONS = [
    {"proto": "tcp", "saddr": "10.1.10.5", "sport": 1000 + i, "daddr": "10.2.20.9",
     "dport": 445 if i % 2 else 443, "policyid": 3}
    for i in range(10)
] + [{"proto": "udp", "saddr": "10.1.30.7", "sport": 5, "daddr": "8.8.8.8", "dport": 53, "policyid": 1}]


class FakeFortiGate:
    def __init__(self, version="v8.0.3", serial="FGT60FTK00000001", missing=(), sessions=SESSIONS):
        self.version, self.serial = version, serial
        self.missing, self.sessions = missing, sessions
        self.calls: list[httpx.URL] = []

    def __call__(self, request):
        self.calls.append(request.url)
        path = request.url.path.removeprefix("/api/v2/")
        if path in self.missing:
            return httpx.Response(404, json={"status": "error"})
        if "," in request.url.params.get("resource", ""):  # seen on a 60F, 8.0.3
            return httpx.Response(400, json={"status": "error"})
        results = {
            "monitor/system/status": {"hostname": "FG-A", "model_number": "60F"},
            "monitor/system/resource/usage": {
                "cpu": [{"current": 7, "historical": {"1-min": {"values": [[1, 2]] * 60}}}],
                "mem": [{"current": 48}], "session": [{"current": 90}],
                "session6": [{"current": 0}]},
            "monitor/system/interface": {
                "vlan10": {"name": "vlan10", "ip": "10.1.10.1", "mask": 24, "link": True, "rx_errors": 0},
                "wan1": {"name": "wan1", "ip": "0.0.0.0", "mask": 0, "link": False}},
            "cmdb/system/interface": [
                {"name": "vlan10", "type": "vlan", "interface": "internal1", "vlanid": 10}],
            "cmdb/firewall/policy": [
                {"policyid": n, "name": f"p{n}", "srcintf": [{"name": "vlan10", "q_origin_key": "vlan10"}]}
                for n in (1, 2, 3)],
            "monitor/firewall/policy": [
                {"policyid": 1, "hit_count": 9}, {"policyid": 2, "hit_count": 0}],
            "cmdb/firewall/policy/1": [{"policyid": 1, "comments": "", "psk": "ENC abc"}],
            "cmdb/firewall/address": [
                {"name": f"host{i}", "subnet": "10.0.0.1 255.255.255.255"} for i in range(500)],
            "monitor/vpn/ipsec": [
                {"name": "S2S-A-B", "rgwy": "203.0.113.2",
                 "proxyid": [{"p2name": "p2", "status": "up"}]}],
            "monitor/vpn/ssl": [],
            # Ignores every filter, like FortiOS 8.0.3 (known issue 1267118).
            "monitor/firewall/sessions": {"details": self.sessions},
            "monitor/firewall/session": {"details": self.sessions},
        }[path]
        return httpx.Response(200, json={
            "version": self.version, "build": 253, "serial": self.serial, "results": results})

    def paths(self):
        return [u.path.removeprefix("/api/v2/") for u in self.calls]


def call(fake, tool, max_chars=12_000, error=False, **args):
    async def run():
        config = Config(devices={"fg-a": DeviceConfig("fg-a", "fw.test", "tok")},
                        max_response_chars=max_chars)
        registry = DeviceRegistry(config)
        client = registry.get()
        client._http = httpx.AsyncClient(
            base_url=client._http.base_url, transport=httpx.MockTransport(fake))
        mcp = FastMCP("test")
        monitor.register(mcp, registry)
        async with Client(mcp) as c:
            res = await c.call_tool(tool, args, raise_on_error=False)
            text = "".join(b.text for b in res.content)
            assert res.is_error is error, text
            return text if error else json.loads(text)
    return asyncio.run(run())


def test_status_drops_history():
    out = call(FakeFortiGate(), "get_system_status")
    assert out["fortios_version"] == "8.0.3" and out["build"] == 253
    assert out["resource_usage"] == {
        "cpu_percent": 7, "memory_percent": 48, "sessions": 90}


def test_interfaces_merge_vlan_config():
    out = call(FakeFortiGate(), "list_interfaces")
    vlan, wan = out["items"]
    assert vlan["vlanid"] == 10 and vlan["parent"] == "internal1" and vlan["ip"] == "10.1.10.1/24"
    assert "ip" not in wan and wan["link"] is False


def test_sessions_filtered_even_if_device_ignores_filters():
    fake = FakeFortiGate()
    out = call(fake, "search_sessions", source_ip="10.1.10.0/24", destination_port=445)
    assert out["total"] == 5 and out["scanned"] == 11
    assert {s["dport"] for s in out["items"]} == {445}
    assert "monitor/firewall/sessions" in fake.paths()


def test_sessions_legacy_endpoint_uses_its_own_parameter_names():
    fake = FakeFortiGate(version="v7.4.8")
    out = call(fake, "search_sessions", source_ip="10.1.30.7", destination_port=53)
    assert out["total"] == 1
    q = fake.calls[-1]
    assert q.path.endswith("firewall/session")
    assert q.params["source"] == "10.1.30.7" and q.params["destport"] == "53"
    assert "srcaddr" not in q.params


def test_sessions_fall_back_when_endpoint_missing():
    fake = FakeFortiGate(missing=("monitor/firewall/sessions",))
    assert call(fake, "search_sessions", destination_ip="8.8.8.8")["total"] == 1


def test_sessions_warn_when_scan_is_cut():
    assert "warning" in call(FakeFortiGate(sessions=SESSIONS * 100), "search_sessions")


def test_sessions_unknown_format_is_an_error_not_empty():
    text = call(FakeFortiGate(sessions=[{"foo": 1}]), "search_sessions", error=True)
    assert "Unknown session format" in text


def test_bad_ip_is_reported():
    assert "not a valid IP" in call(FakeFortiGate(), "search_sessions", source_ip="abc", error=True)


def test_60f_does_not_query_ssl_vpn():
    fake = FakeFortiGate()
    out = call(fake, "get_vpn_status")
    assert out["items"][0]["up"] is True
    assert "monitor/vpn/ssl" not in fake.paths()


def test_other_models_still_query_ssl_vpn():
    fake = FakeFortiGate(serial="FG100FTK00000001")
    call(fake, "get_vpn_status")
    assert "monitor/vpn/ssl" in fake.paths()


def test_unused_policies_exclude_unknown_counters():
    out = call(FakeFortiGate(), "list_firewall_policies", unused_only=True)
    assert [p["policyid"] for p in out["items"]] == [2]
    assert out["policies_without_counter"] == [3]
    assert out["items"][0]["srcintf"] == ["vlan10"]


def test_policy_detail_hides_secrets():
    assert call(FakeFortiGate(), "get_firewall_policy", policy_id=1) == {
        "policyid": 1, "psk": "<redacted>"}


def test_paging_covers_everything_within_the_size_limit():
    fake, seen, start = FakeFortiGate(), [], 0
    while True:
        out = call(fake, "list_address_objects", max_chars=2_000, start=start, limit=100)
        assert len(json.dumps(out, separators=(",", ":"))) <= 2_000
        seen += [i["name"] for i in out["items"]]
        if "next_start" not in out:
            break
        start = out["next_start"]
    assert seen == [f"host{i}" for i in range(500)]


def test_search_and_null_arguments():
    out = call(FakeFortiGate(), "list_address_objects", search="host499", device="null", vdom="None")
    assert out["total"] == 1


def test_read_only_blocks_writes():
    client = DeviceRegistry(Config(devices={"a": DeviceConfig("a", "h", "t")})).get()
    with pytest.raises(FortiOSError, match="read-only"):
        asyncio.run(client.request("POST", "cmdb/firewall/address", json={}))


def test_device_names_are_in_the_schema():
    config = Config(devices={n: DeviceConfig(n, "h", "t") for n in ("fg-a", "fg-b")})

    async def run():
        async with Client(create_server(config)) as c:
            return await c.list_tools()
    tools = asyncio.run(run())
    assert len(tools) == 10
    assert all("fg-a, fg-b" in json.dumps(t.model_dump(mode="json")) for t in tools)


def test_quirks():
    assert quirks.parse_version("FortiGate-60F v8.0.3,build0253,261210 (GA.M)") == (8, 0, 3)
    assert quirks.endpoint("sessions", (7, 6, 4)) == "firewall/session"
    assert quirks.has_ssl_vpn((7, 4, 8), "FGT60FTK1")
    assert not quirks.has_ssl_vpn((8, 0, 1), "FGT60FTK1")
    with pytest.raises(quirks.UnsupportedVersion):
        quirks.check_supported((6, 2, 0))
