"""Plan, apply and undo configuration changes.

Planning only reads. Applying is reachable from the terminal command alone
(apply.py), never from an MCP tool, so the model cannot approve its own changes.
"""
from __future__ import annotations

import ipaddress
import json
import re
import secrets
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .cli_parser import BY_PATH, INT_KEYS, PLACEHOLDER, Change, CLIError, parse
from .client import EndpointNotFound, FortiGateClient, FortiOSError
from .config import Config, default_config_path
from .files import write_private

PLAN_TTL = 24 * 3600
# On the interface used to reach the firewall, only cosmetic fields may change.
SAFE_ON_MANAGEMENT = {"alias", "description", "role", "device-identification"}


class PlanError(Exception):
    pass


def plans_dir(config: Config) -> Path:
    return (config.path or default_config_path()).parent / "plans"


# ----------------------------------------------------------------------
# Reading and comparing
# ----------------------------------------------------------------------
def _url(path: str, key: Any) -> str:
    return f"{path}/{quote(str(key), safe='')}"


async def read(client: FortiGateClient, path: str, key: Any) -> dict | None:
    try:
        found = await client.cmdb_get(_url(path, key))
    except EndpointNotFound:
        return None
    if isinstance(found, list):
        return found[0] if found else None
    return found or None


def norm(path: str, name: str, value: Any) -> Any:
    """Comparable form of a value, whether it comes from the CLI or from REST."""
    table = BY_PATH[path]
    if name in table.children:
        child = table.children[name]
        rows = []
        for r in value or []:
            rows.append(tuple(sorted((k, str(v)) for k, v in r.items() if k != "q_origin_key")))
        return sorted(rows, key=lambda r: dict(r).get(child.key, ""))
    if name in table.lists:
        return sorted(str(v.get("name", v) if isinstance(v, dict) else v) for v in value or [])
    if name in table.objects:
        sub = table.objects[name]
        return {k: sorted(str(v or "").split()) if k in sub.unordered else str(v)
                for k, v in (value or {}).items()}
    if name in table.unordered:
        return sorted(str(value or "").split())
    return str(value if value is not None else "")


def differs(path: str, name: str, wanted: Any, current: dict) -> bool:
    if name in BY_PATH[path].children:
        # FortiOS returns extra default fields in child rows: compare ours only.
        key = BY_PATH[path].children[name].key
        have = {str(r.get(key)): r for r in current.get(name) or []}
        return len(have) != len(wanted) or any(
            str(r[key]) not in have
            or any(str(have[str(r[key])].get(k, "")) != str(v) for k, v in r.items())
            for r in wanted
        )
    if name in BY_PATH[path].objects:
        # Compare only what was asked: FortiOS fills in the rest of the block.
        have = norm(path, name, {k: (current.get(name) or {}).get(k, "") for k in wanted})
        return have != norm(path, name, wanted)
    return norm(path, name, wanted) != norm(path, name, current.get(name))


def restorable(path: str, name: str, value: Any, wanted: Any = None) -> Any:
    """Current value in the form a PUT accepts (no bookkeeping keys)."""
    if name in BY_PATH[path].lists:
        return [{"name": v["name"]} for v in value or [] if isinstance(v, dict) and "name" in v]
    if name in BY_PATH[path].objects:
        return {k: v for k, v in (value or {}).items() if k in (wanted or {})}
    if isinstance(value, list):
        return [{k: x for k, x in v.items() if k != "q_origin_key"} if isinstance(v, dict) else v
                for v in value]
    return "" if value is None else value


def is_secret(path: str, name: str) -> bool:
    return name in BY_PATH[path].secrets


# ----------------------------------------------------------------------
# Safety checks
# ----------------------------------------------------------------------
def _iface(text: Any):
    """'10.1.10.1 255.255.255.0' -> IPv4Interface, or None if unset/invalid."""
    parts = str(text or "").split()
    if len(parts) != 2:
        return None
    try:
        ip = ipaddress.IPv4Interface("/".join(parts))
    except ValueError:
        return None
    return None if ip.ip == ipaddress.IPv4Address(0) else ip


async def check_safety(client: FortiGateClient, changes: list[Change]) -> str | None:
    """Refuse changes that could cut our own access. Returns the management interface."""
    interfaces = await client.cmdb_get("system/interface", format="name|ip")
    current = {i["name"]: _iface(i.get("ip")) for i in interfaces if i.get("name")}
    management = next(
        (n for n, ip in current.items() if ip and str(ip.ip) == client.cfg.host), None
    )
    mgmt_net = current[management].network if management else None
    addresses = dict(current)

    for c in changes:
        if c.path == "system/interface":
            risky = set(c.fields) - SAFE_ON_MANAGEMENT
            if risky and c.id == management:
                raise PlanError(
                    f"{c.label} is the interface used to manage this FortiGate. Changing "
                    f"{', '.join(sorted(risky))} could lock you out: do it from the console."
                )
            if risky and management is None and current.get(c.id):
                raise PlanError(
                    f"Cannot tell which interface holds {client.cfg.host}, so changing "
                    f"the existing {c.label} is not safe: do it from the console."
                )
            if "ip" in c.fields:
                ip = _iface(c.fields["ip"])
                if ip is None and str(c.fields["ip"]) != "0.0.0.0 0.0.0.0":
                    raise PlanError(f"{c.label}: '{c.fields['ip']}' is not a valid 'IP MASK'")
                addresses[c.id] = ip
        if c.path == "router/static" and mgmt_net and c.fields.get("dst"):
            dst = _iface(c.fields["dst"])
            if dst and dst.network.subnet_of(mgmt_net):
                raise PlanError(f"{c.label} would redirect the management network {mgmt_net}")

    touched = {c.id for c in changes if c.path == "system/interface" and "ip" in c.fields}
    for name in touched:
        a = addresses.get(name)
        for other, b in addresses.items():
            if other != name and a and b and a.network.overlaps(b.network):
                raise PlanError(
                    f"system/interface '{name}' ({a}) overlaps '{other}' ({b})"
                )
    return management


async def check_schema(client: FortiGateClient, changes: list[Change]) -> list[str]:
    """Check field names and options against the schema of this very device."""
    warnings = []
    for path in dict.fromkeys(c.path for c in changes):
        try:
            schema = await client.cmdb_get(path, action="schema")
            children = schema["children"]
            assert isinstance(children, dict) and children
        except (FortiOSError, KeyError, TypeError, AssertionError):
            warnings.append(f"{path}: field names could not be checked on the device")
            continue
        for c in (c for c in changes if c.path == path):
            for name, value in c.fields.items():
                if name not in children:
                    raise PlanError(
                        f"line {c.line}: '{name}' does not exist in {path} on this FortiOS version"
                    )
                options = children[name].get("options") if isinstance(children[name], dict) else None
                if isinstance(options, list) and options and isinstance(value, str):
                    valid = {str(o.get("name")) for o in options if isinstance(o, dict)}
                    wrong = [w for w in value.split() if w not in valid]
                    if valid and wrong:
                        raise PlanError(
                            f"line {c.line}: '{name}' does not accept {', '.join(wrong)}. "
                            f"Options: {', '.join(sorted(valid)[:30])}"
                        )
    return warnings


# ----------------------------------------------------------------------
# Plan
# ----------------------------------------------------------------------
async def make_plan(client: FortiGateClient, config: Config, cli: str) -> dict[str, Any]:
    try:
        changes = parse(cli)
    except CLIError as e:
        raise PlanError(str(e)) from e

    seen = set()
    for c in changes:
        ident = (c.path, c.id if c.id is not None else c.fields["name"])
        if ident in seen:
            raise PlanError(f"line {c.line}: {c.label} appears twice; join both blocks")
        seen.add(ident)

    management = await check_safety(client, changes)
    warnings = await check_schema(client, changes)
    if management is None:
        warnings.append(f"no interface holds {client.cfg.host}; management protection is limited")

    policies = None
    tunnels = {c.id for c in changes if c.path == "vpn.ipsec/phase1-interface"}
    ops, unchanged = [], []
    for c in changes:
        key, fields = c.id, dict(c.fields)
        if c.path == "firewall/policy" and key is None:
            # Identify `edit 0` by name, so repeating a block does not duplicate it.
            if policies is None:
                policies = await client.cmdb_get("firewall/policy", format="policyid|name")
            key = next((p["policyid"] for p in policies if p.get("name") == fields["name"]), None)
        current = await read(client, c.path, key) if key is not None else None

        if current is None:
            if c.path == "system/interface" and "vlanid" in fields:
                fields.setdefault("type", "vlan")
                fields.setdefault("vdom", client.cfg.vdom or "root")
            from_tunnel = c.path == "system/interface" and key in tunnels
            if c.path == "system/interface" and not from_tunnel and "vlanid" not in fields:
                raise PlanError(
                    f"line {c.line}: interface '{key}' does not exist (only VLANs can be created)"
                )
            ops.append({"action": "update" if from_tunnel else "create", "path": c.path,
                        "keyname": c.key, "key": key, "fields": fields,
                        "before": None, "created_by_tunnel": from_tunnel})
            continue
        changed = {
            k: v for k, v in fields.items()
            if is_secret(c.path, k) or differs(c.path, k, v, current)
        }
        if not changed:
            unchanged.append(c.label)
            continue
        ops.append({"action": "update", "path": c.path, "keyname": c.key, "key": key,
                    "fields": changed, "before": {k: restorable(c.path, k, current.get(k), changed[k]) for k in changed
                                                  if k in current and not is_secret(c.path, k)},
                    "created_by_tunnel": False})
        unknown = [k for k in changed if k not in current and not is_secret(c.path, k)]
        if unknown:
            warnings.append(f"{c.label}: undo cannot restore {', '.join(unknown)} "
                            "(FortiOS does not show the current value)")
        if any(is_secret(c.path, k) for k in changed):
            warnings.append(f"{c.label}: undo cannot bring back the previous secret")
    if any(o["action"] == "update" and o["path"] in ("router/static", "firewall/policy") for o in ops):
        warnings.append("it modifies existing routes or policies: check the before/after")

    plan = {
        "id": secrets.token_hex(3), "device": client.cfg.name, "serial": client.serial,
        "created": int(time.time()), "status": "pending", "ops": ops,
        "unchanged": unchanged, "warnings": warnings, "done": [],
    }
    if ops:
        save_plan(config, plan)
    return plan


def save_plan(config: Config, plan: dict) -> None:
    write_private(plans_dir(config) / f"{plan['id']}.json",
                  json.dumps(plan, ensure_ascii=False, indent=1))


def load_plan(config: Config, plan_id: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{6}", plan_id):
        raise PlanError(f"'{plan_id}' is not a plan id")
    path = plans_dir(config) / f"{plan_id}.json"
    if not path.is_file():
        raise PlanError(f"Plan {plan_id} not found")
    return json.loads(path.read_text(encoding="utf-8"))


def show(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(f"{k}={v}" for k, v in value.items()) or "(empty)"
    if isinstance(value, list):
        parts = []
        for v in value:
            if isinstance(v, dict):
                v = {k: x for k, x in v.items() if k != "q_origin_key"}
                parts.append(str(v["name"]) if set(v) == {"name"} else
                             " ".join(f"{k}={x}" for k, x in v.items() if x not in ("", None)))
            else:
                parts.append(str(v))
        return ", ".join(parts)
    return "(empty)" if value in ("", None) else str(value)


def op_label(op: dict) -> str:
    return f"{op['path']} '{op['fields'].get('name', 'new') if op['key'] is None else op['key']}'"


def placeholders(plan: dict) -> list[str]:
    return list(dict.fromkeys(
        v for o in plan["ops"] for k, v in o["fields"].items()
        if is_secret(o["path"], k) and PLACEHOLDER.fullmatch(str(v))
    ))


# ----------------------------------------------------------------------
# Apply and undo
# ----------------------------------------------------------------------
async def apply_plan(client: FortiGateClient, config: Config, plan: dict,
                     values: dict[str, str], report=lambda text: None) -> None:
    """Apply in order, checking each change. The journal is saved after every
    step, so undo works even if this process dies half way."""
    if plan["status"] != "pending":
        raise PlanError(f"Plan {plan['id']} is already '{plan['status']}'")
    if time.time() - plan["created"] > PLAN_TTL:
        raise PlanError("This plan is more than 24 hours old: make a new one")
    await client.identify()
    if plan["serial"] and client.serial != plan["serial"]:
        raise PlanError(f"The plan was made for {plan['serial']}, this is {client.serial}")
    await check_safety(client, [
        Change(o["path"], o["keyname"], o["key"], o["fields"]) for o in plan["ops"]
    ])
    await _check_drift(client, plan)

    plan["status"] = "applying"
    save_plan(config, plan)
    for op in plan["ops"]:
        body = {k: values.get(str(v), v) if is_secret(op["path"], k) else v
                for k, v in op["fields"].items()}
        entry = {"action": op["action"], "path": op["path"], "key": op["key"],
                 "before": op["before"]}
        if op["created_by_tunnel"]:
            current = await read(client, op["path"], op["key"])
            if current is None:
                raise PlanError(f"{op_label(op)} was not created by its tunnel")
            entry["before"] = {k: restorable(op["path"], k, current.get(k), body[k])
                               for k in body if k in current}

        # Written before the request: if the answer is lost, undo still knows.
        plan["done"].append(entry)
        save_plan(config, plan)
        if op["action"] == "create":
            if op["key"] is not None:
                body = {op["keyname"]: op["key"], **body}
            try:
                answer = await client.request("POST", f"cmdb/{op['path']}", json=body)
            except FortiOSError as e:
                if not e.uncertain:
                    plan["done"].pop()
                    save_plan(config, plan)
                raise
            if op["key"] is None:
                key = answer.get("mkey")
                if key in (None, ""):
                    raise PlanError(f"{op_label(op)}: FortiOS did not return its id")
                entry["key"] = int(key) if op["keyname"] in INT_KEYS else key
                save_plan(config, plan)
        else:
            await client.request("PUT", f"cmdb/{_url(op['path'], op['key'])}", json=body)

        current = await read(client, op["path"], entry["key"])
        if current is None:
            raise PlanError(f"{op_label(op)}: not found after applying it")
        wrong = [k for k, v in op["fields"].items()
                 if not is_secret(op["path"], k) and differs(op["path"], k, v, current)]
        if wrong:
            raise PlanError(op_label(op) + ": FortiOS kept a different value in " + ", ".join(
                f"{k} ({show(current.get(k))})" for k in wrong))
        report(op_label(op))
    plan["status"] = "applied"
    save_plan(config, plan)


async def _check_drift(client: FortiGateClient, plan: dict) -> None:
    for op in plan["ops"]:
        if op["created_by_tunnel"]:
            continue
        if op["key"] is None:
            policies = await client.cmdb_get(op["path"], format="policyid|name")
            exists = any(p.get("name") == op["fields"]["name"] for p in policies)
            stale = exists
        else:
            current = await read(client, op["path"], op["key"])
            if op["action"] == "create":
                stale = current is not None
            else:
                stale = current is None or any(
                    differs(op["path"], k, v, current) for k, v in op["before"].items())
        if stale:
            raise PlanError(f"{op_label(op)} has changed since the plan was made: make a new one")


async def undo_plan(client: FortiGateClient, config: Config, plan: dict,
                    report=lambda text: None) -> list[str]:
    """Revert what was applied, newest first. Returns what could not be undone."""
    if plan["status"] not in ("applying", "applied", "partly undone"):
        raise PlanError(f"Plan {plan['id']} is '{plan['status']}': nothing to undo")
    await client.identify()
    if plan["serial"] and client.serial != plan["serial"]:
        raise PlanError(f"The plan was made for {plan['serial']}, this is {client.serial}")
    problems, pending = [], []
    for entry in reversed(plan["done"]):
        label = f"{entry['path']} '{entry['key']}'"
        try:
            if entry["action"] == "create":
                if entry["key"] is None:
                    raise PlanError("unknown id; look for it in the GUI")
                if await read(client, entry["path"], entry["key"]) is not None:
                    await client.request("DELETE", f"cmdb/{_url(entry['path'], entry['key'])}")
            elif entry["before"]:
                await client.request(
                    "PUT", f"cmdb/{_url(entry['path'], entry['key'])}", json=entry["before"])
            report(label)
        except (FortiOSError, PlanError) as e:
            problems.append(f"{label}: {e}")
            pending.insert(0, entry)
    plan["done"] = pending
    plan["status"] = "partly undone" if problems else "undone"
    save_plan(config, plan)
    return problems
