"""Planning, applying and undoing changes against a FortiGate with state."""
import asyncio
import copy
import json
import os
import re
from urllib.parse import unquote

import httpx
import pytest
from fastmcp import Client, FastMCP

from fortigate_mcp import apply, changes, cli_parser
from fortigate_mcp.client import DeviceRegistry, FortiGateClient, FortiOSError
from fortigate_mcp.config import Config, DeviceConfig
from fortigate_mcp.tools import plan as plan_tool

KEYS = {"firewall/policy": "policyid", "router/static": "seq-num", "system.dhcp/server": "id",
        "webfilter/urlfilter": "id", "dnsfilter/domain-filter": "id"}


class FakeFortiGate:
    def __init__(self):
        self.db = {
            "system/interface": {
                "internal": {"name": "internal", "ip": "192.168.1.100 255.255.255.0",
                             "allowaccess": "ping https ssh", "alias": ""},
                "dmz": {"name": "dmz", "ip": "10.10.10.1 255.255.255.0", "allowaccess": "ping",
                        "alias": "", "mode": "static", "role": "undefined"},
            },
            "firewall/address": {"OLD": {"name": "OLD", "subnet": "10.9.0.0 255.255.0.0"}},
        }
        self.writes, self.tokens = [], set()
        self.fail_on, self.lose_answer_on = None, None

    def __call__(self, request):
        self.tokens.add(request.headers["Authorization"])
        path = unquote(request.url.raw_path.decode().split("?")[0]).removeprefix("/api/v2/")
        kind, path = path.split("/", 1)
        if kind == "monitor":
            return self.answer({})
        table, _, key = path.partition("/")
        table2, _, key = key.partition("/")
        table = f"{table}/{table2}"
        rows = self.db.setdefault(table, {})
        if request.url.params.get("action") == "schema":
            if table != "system/interface":
                return self.answer({"unexpected": "shape"})
            fields = ("name", "ip", "alias", "vlanid", "interface", "vdom", "type",
                      "remote-ip", "description", "device-identification", "mode", "status")
            return self.answer({"children": {
                **{f: {"type": "string"} for f in fields},
                "role": {"options": [{"name": "lan"}, {"name": "dmz"}, {"name": "wan"}]},
                "allowaccess": {"options": [{"name": n} for n in ("ping", "https", "ssh")]}}})
        if request.method == "GET":
            if not key:
                return self.answer(list(rows.values()))
            return self.answer([rows[key]]) if key in rows else httpx.Response(404, json={})
        body = json.loads(request.content) if request.content else {}
        self.writes.append((request.method, path, body))
        if self.fail_on and self.fail_on in json.dumps(body):
            return httpx.Response(500, json={"error": -651})
        body = {k: ([{**r, "q_origin_key": r["name"]} if "name" in r else {**r, "vci-match": "disable"}
                     for r in v] if isinstance(v, list) else v) for k, v in body.items()}
        if request.method == "POST":
            name = KEYS.get(table, "name")
            key = str(body.get(name) or len(rows) + 1)
            assert key not in rows
            rows[key] = {name: int(key) if name != "name" else key, **body}
            if table == "vpn.ipsec/phase1-interface":
                self.db["system/interface"][key] = {
                    "name": key, "type": "tunnel", "ip": "0.0.0.0 0.0.0.0",
                    "remote-ip": "0.0.0.0 0.0.0.0", "allowaccess": ""}
        elif request.method == "PUT":
            for k, v in body.items():
                rows[key][k] = {**rows[key].get(k, {}), **v} if isinstance(v, dict) else v
        else:
            del rows[key]
            if table == "vpn.ipsec/phase1-interface":
                del self.db["system/interface"][key]
        if self.lose_answer_on and self.lose_answer_on in json.dumps(body):
            raise httpx.ReadTimeout("lost", request=request)
        return self.answer({}, mkey=int(key) if key.isdigit() else key)

    def answer(self, results, **extra):
        return httpx.Response(200, json={
            "version": "v8.0.3", "serial": "FGT60F0", "results": results, **extra})


@pytest.fixture
def lab(tmp_path, monkeypatch):
    config = Config(devices={"fg-a": DeviceConfig("fg-a", "192.168.1.100", "ro-token")},
                    path=tmp_path / "config.yaml")
    fake = FakeFortiGate()
    original = httpx.AsyncClient.__init__

    def init(self, *a, **kw):
        if "base_url" in kw:
            kw["transport"] = httpx.MockTransport(fake)
        original(self, *a, **kw)
    monkeypatch.setattr(httpx.AsyncClient, "__init__", init)
    monkeypatch.setattr(apply, "load_config", lambda: config)
    apply.write_private(apply.tokens_path(config), "fg-a: rw-token\n")
    return config, fake


def make(config, cli):
    async def run():
        return await changes.make_plan(FortiGateClient(config.devices["fg-a"]), config, cli)
    return asyncio.run(run())


def terminal(monkeypatch, *argv, answers=("fg-a",), secrets=()):
    answers, secrets = iter(answers), iter(secrets)
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    monkeypatch.setattr("getpass.getpass", lambda *_: next(secrets))
    monkeypatch.setattr("sys.argv", ["fortigate-mcp-apply", *argv])
    apply.main()


VLAN = """
config system interface
    edit "VL10-USERS"          # comentario
        set vdom "root"
        set alias "USERS"
        set interface "internal1"
        set vlanid 10
        set ip 10.1.10.1 255.255.255.0
        set allowaccess ping
        set role lan
    next
    edit "dmz"
        set ip 10.1.50.1 255.255.255.0
        set allowaccess ping
    next
end
config system dhcp server
    edit 10
        set interface "VL10-USERS"
        set lease-time 28800
        config ip-range
            edit 1
                set start-ip 10.1.10.100
                set end-ip 10.1.10.199
            next
        end
    next
end
config firewall policy
    edit 0
        set name "LAN-to-INTERNET"
        set srcintf "VL10-USERS"
        set dstintf "wan1"
        set srcaddr "all" "OLD"
        set action accept
        set comments "Túnel #1 de prueba"
    next
end
"""
TUNNEL = """
config vpn ipsec phase1-interface
    edit "S2S-A-B"
        set remote-gw 203.0.113.2
        set dhgrp 21 20
        set psksecret <PSK_S2S>
    next
end
config system interface
    edit "S2S-A-B"
        set ip 10.255.12.1 255.255.255.255
        set allowaccess ping
    next
end
"""


def test_full_cycle(lab, monkeypatch, capsys):
    config, fake = lab
    before = copy.deepcopy(fake.db)
    plan = make(config, VLAN)
    assert fake.writes == [] and plan["status"] == "pending"
    assert [o["action"] for o in plan["ops"]] == ["create", "update", "create", "create"]
    assert plan["ops"][1]["fields"] == {"ip": "10.1.50.1 255.255.255.0"}  # only the difference

    terminal(monkeypatch, plan["id"])
    vlan = fake.db["system/interface"]["VL10-USERS"]
    assert vlan["type"] == "vlan" and vlan["vlanid"] == 10
    assert fake.db["firewall/policy"]["1"]["comments"] == "Túnel #1 de prueba"
    out = capsys.readouterr().out
    assert "10.10.10.1 255.255.255.0  ->  10.1.50.1" in out and "Aplicado" in out

    assert make(config, VLAN)["ops"] == []  # repeating it changes nothing
    with pytest.raises(SystemExit):
        terminal(monkeypatch, plan["id"])

    terminal(monkeypatch, "--undo", plan["id"])
    assert {t: r for t, r in fake.db.items() if r} == before


FILTERS = """
config webfilter urlfilter
    edit 10
        set name "LAB-URL"
        config entries
            edit 1
                set url "example.net"
                set type wildcard
                set action block
            next
        end
    next
end
config webfilter profile
    edit "LAB-WEB"
        set feature-set flow
        config web
            set urlfilter-table 10
        end
        config ftgd-wf
            set options error-allow ftgd-disable
        end
    next
end
"""


def test_filters_without_licence(lab, monkeypatch):
    config, fake = lab
    before = {"name": "LAB-WEB", "feature-set": "flow", "web": {"urlfilter-table": 0, "safe-search": ""},
              "ftgd-wf": {"options": "ftgd-disable", "filters": [{"id": 1}]}}
    fake.db["webfilter/profile"] = {"LAB-WEB": copy.deepcopy(before)}
    plan = make(config, FILTERS)
    assert plan["ops"][1]["fields"] == {
        "web": {"urlfilter-table": 10}, "ftgd-wf": {"options": "error-allow ftgd-disable"}}
    terminal(monkeypatch, plan["id"])
    assert make(config, FILTERS.replace("error-allow ftgd-disable", "ftgd-disable error-allow"))["ops"] == []
    terminal(monkeypatch, "--undo", plan["id"])
    after = fake.db["webfilter/profile"]["LAB-WEB"]
    assert after["web"]["urlfilter-table"] == 0 and after["ftgd-wf"]["options"] == "ftgd-disable"
    assert not fake.db["webfilter/urlfilter"]


def test_nested_block_rules():
    with pytest.raises(cli_parser.CLIError, match="not used inside"):
        cli_parser.parse("config webfilter profile\nedit A\nconfig web\nedit 1\nend\nnext\nend")


def test_plan_uses_read_token_and_apply_the_write_one(lab, monkeypatch):
    config, fake = lab
    plan = make(config, VLAN)
    assert fake.tokens == {"Bearer ro-token"}
    fake.tokens.clear()
    terminal(monkeypatch, plan["id"])
    assert fake.tokens == {"Bearer rw-token"}


def test_nothing_happens_without_confirmation(lab, monkeypatch):
    config, fake = lab
    plan = make(config, VLAN)
    for answer in ("", "y", "fg-b"):
        with pytest.raises(SystemExit, match="No se ha cambiado nada"):
            terminal(monkeypatch, plan["id"], answers=(answer,))
    assert fake.writes == []


def test_tunnel_secret_only_travels_to_the_firewall(lab, monkeypatch, tmp_path, capsys):
    config, fake = lab
    plan = make(config, TUNNEL)
    terminal(monkeypatch, plan["id"], secrets=("s3cr3t-psk", "s3cr3t-psk"))
    assert fake.db["vpn.ipsec/phase1-interface"]["S2S-A-B"]["psksecret"] == "s3cr3t-psk"
    assert fake.db["system/interface"]["S2S-A-B"]["ip"].startswith("10.255.12.1")
    files = list((tmp_path / "plans").iterdir())
    assert files and all("s3cr3t" not in f.read_text() for f in files)
    assert all(os.stat(f).st_mode & 0o777 == 0o600 for f in files)
    assert "s3cr3t" not in capsys.readouterr().out
    terminal(monkeypatch, "--undo", plan["id"])
    assert "S2S-A-B" not in fake.db["system/interface"]


def test_failure_half_way_offers_undo(lab, monkeypatch, capsys):
    config, fake = lab
    before = copy.deepcopy(fake.db)
    plan = make(config, VLAN)
    fake.fail_on = "LAN-to-INTERNET"
    with pytest.raises(SystemExit):
        terminal(monkeypatch, plan["id"], answers=("fg-a", ""))
    assert {t: r for t, r in fake.db.items() if r} == before
    assert "Todo deshecho" in capsys.readouterr().out


def test_lost_answer_is_still_undone(lab, monkeypatch):
    config, fake = lab
    plan = make(config, VLAN)
    fake.lose_answer_on = "VL10-USERS"
    with pytest.raises(SystemExit):
        terminal(monkeypatch, plan["id"], answers=("fg-a", "s"))
    assert "VL10-USERS" not in fake.db["system/interface"]


def test_drift_is_detected(lab, monkeypatch):
    config, fake = lab
    plan = make(config, VLAN)
    fake.db["system/interface"]["dmz"]["ip"] = "10.7.7.1 255.255.255.0"
    with pytest.raises(SystemExit):
        terminal(monkeypatch, plan["id"])
    assert fake.writes == []


def iface(name, *lines):
    return "config system interface\nedit " + name + "\n" + "\n".join(lines) + "\nnext\nend"


@pytest.mark.parametrize("cli,message", [
    (iface("internal", "set allowaccess ping"), "lock you out"),
    (iface("internal", "set ip 10.1.254.1 255.255.255.0"), "lock you out"),
    (iface("dmz", "set ip 192.168.1.211 255.255.255.0"), "overlaps"),
    (iface("dmz", "set ip 10.1.50.1"), "not a valid 'IP MASK'"),
    (iface("dmz", "set rol lan"), "does not exist"),
    (iface("dmz", "set role lam"), "does not accept lam"),
    (iface("port99", "set alias x"), "only VLANs"),
    ("config system global\nset admin-sport 8443\nend", "cannot be changed from here"),
    ("config system admin\ndelete admin\nend", "cannot be changed from here"),
    ("config firewall policy\ndelete 1\nend", "not supported"),
    ("config firewall policy\npurge\nend", "not supported"),
    ("config firewall policy\nedit 0\nset action accept\nnext\nend", "needs 'set name'"),
    ("config firewall address\nedit A\nset subnet 1.1.1.1 255.255.255.255\nnext", "missing 'end'"),
    ("config user local\nedit jose\nset passwd Clave123\nnext\nend", "do not write secrets"),
    (iface("dmz", "set pptp-password Clave1"), "is a secret"),
    ("config router static\nedit 5\nset dst 192.168.1.0 255.255.255.128\nset device dmz\nnext\nend",
     "redirect the management"),
    ('config firewall address\nedit "A"\nset subnet "1.1.1.1\nnext\nend', "line 3"),
])
def test_rejected_plans(lab, cli, message):
    config, fake = lab
    with pytest.raises(changes.PlanError, match=re.escape(message)):
        make(config, cli)
    assert fake.writes == [] and not changes.plans_dir(config).exists()


def test_management_alias_is_allowed(lab):
    assert make(lab[0], iface("internal", 'set alias "OOB"'))["ops"]


def test_model_can_only_plan(lab):
    config, fake = lab

    async def run():
        mcp = FastMCP("t")
        plan_tool.register(mcp, DeviceRegistry(config))
        async with Client(mcp) as c:
            assert [t.name for t in await c.list_tools()] == ["plan_config"]
            good = await c.call_tool("plan_config", {"cli": VLAN})
            bad = await c.call_tool("plan_config", {"cli": "reboot"}, raise_on_error=False)
            return json.loads(good.content[0].text), bad.content[0].text
    good, bad = asyncio.run(run())
    assert good["status"] == "NOT applied yet"
    assert re.fullmatch(r"fortigate-mcp-apply [0-9a-f]{6}", good["tell_user_to_run"])
    assert "nothing was changed" in bad
    assert fake.writes == []


def test_set_token(lab, monkeypatch):
    with pytest.raises(SystemExit, match="lectura"):
        terminal(monkeypatch, "--set-token", "fg-a", secrets=("ro-token",))
    terminal(monkeypatch, "--set-token", "fg-a", secrets=("new",))
    assert apply.load_tokens(lab[0]) == {"fg-a": "new"}


def test_plan_ids_cannot_leave_the_folder(lab):
    with pytest.raises(changes.PlanError):
        changes.load_plan(lab[0], "../../x")


def test_parser_quotes_and_apostrophes():
    c, = cli_parser.parse(
        "config firewall address\nedit \"A B\"\nset comment \"d'Or # b\" # c\nend")
    assert c.id == "A B" and c.fields == {"comment": "d'Or # b"}
