"""Read-only tools: status, monitoring, and configuration reads.

Parameters are plain types with simple defaults (no `X | None`): that keeps the
JSON schema short and is easier for small local models to fill in correctly.
"""
import ipaddress
from typing import Annotated, Any

from pydantic import Field

from .. import quirks
from ..client import DeviceRegistry, EndpointNotFound, FortiOSError
from ..compact import clean, fit, page

POLICY_FIELDS = (
    "policyid|name|srcintf|dstintf|srcaddr|dstaddr|service|action|status|"
    "schedule|nat|logtraffic|comments"
)
INTERFACE_FIELDS = "name|type|interface|vlanid|role|allowaccess|mode|status|description"

# How many sessions to read when filtering on our side.
SESSION_SCAN = 1000

READ_ONLY = {"readOnlyHint": True, "destructiveHint": False}

Limit = Annotated[int, Field(description="Max items to return.", ge=1, le=100)]
Start = Annotated[int, Field(description="First item; use next_start to continue.", ge=0)]
Search = Annotated[str, Field(description="Only items containing this text.")]
Vdom = Annotated[str, Field(description="VDOM. Leave empty unless asked.")]


def _opt(value: str) -> str | None:
    """Models sometimes send 'null' or 'none' for an empty argument."""
    value = value.strip()
    return None if value.lower() in ("", "null", "none") else value


def _as_list(results: Any) -> list:
    if isinstance(results, dict):
        return list(results.values())
    return results if isinstance(results, list) else []


def _first(item: dict, *keys: str) -> Any:
    for k in keys:
        if item.get(k) not in (None, ""):
            return item[k]
    return None


# FortiOS name -> name shown to the model, with the unit where it is a percentage.
RESOURCES = {
    "cpu": "cpu_percent", "mem": "memory_percent", "memory": "memory_percent",
    "disk": "disk_percent", "session": "sessions", "sessions": "sessions",
}


def _current(usage: Any) -> dict[str, Any]:
    """resource/usage returns long histories of many counters; keep only the
    current value of the useful ones."""
    out = {}
    for name, series in (usage.items() if isinstance(usage, dict) else ()):
        if name in RESOURCES:
            entry = series[0] if isinstance(series, list) and series else series
            out[RESOURCES[name]] = entry.get("current") if isinstance(entry, dict) else entry
    return out


def _session(raw: dict) -> dict:
    return {
        "proto": _first(raw, "proto", "protocol"),
        "src": _first(raw, "saddr", "srcaddr", "source"),
        "sport": _first(raw, "sport", "srcport", "sourceport"),
        "dst": _first(raw, "daddr", "dstaddr", "destination"),
        "dport": _first(raw, "dport", "dstport", "destport"),
        "srcintf": raw.get("srcintf"),
        "dstintf": raw.get("dstintf"),
        "policyid": raw.get("policyid"),
        "duration": raw.get("duration"),
        "sent": _first(raw, "sentbyte", "sentbytes"),
        "received": _first(raw, "rcvdbyte", "rcvdbytes"),
    }


def _in_net(addr: Any, net) -> bool:
    try:
        return ipaddress.ip_address(str(addr)) in net
    except ValueError:
        return False


def _network(value: str, name: str):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError as e:
        raise FortiOSError(f"{name}: '{value}' is not a valid IP or subnet") from e


def _tunnel(raw: dict) -> dict:
    phase2 = [p for p in raw.get("proxyid") or [] if isinstance(p, dict)]
    return {
        "name": raw.get("name"),
        "remote_gateway": raw.get("rgwy"),
        "user": raw.get("username"),
        "up": any(p.get("status") == "up" for p in phase2),
        "phase2": [{"name": p.get("p2name"), "status": p.get("status")} for p in phase2],
        "bytes_in": raw.get("incoming_bytes"),
        "bytes_out": raw.get("outgoing_bytes"),
        "comments": raw.get("comments"),
    }


def register(mcp, registry: DeviceRegistry) -> None:
    max_chars = registry.config.max_response_chars
    names = sorted(registry.config.devices)
    hint = (
        f"One of: {', '.join(names)}." if len(names) > 1 else "Leave empty (single device)."
    )
    # Naming the devices here saves the model a failed call to discover them.
    Device = Annotated[str, Field(description=hint)]

    def tool(fn):
        return mcp.tool(annotations=READ_ONLY)(fn)

    def paged(items: list, start: int, limit: int, search: str = "", **extra) -> dict[str, Any]:
        return page(
            [clean(i) for i in items], start=start, limit=limit,
            search=_opt(search) or "", max_chars=max_chars, **extra,
        )

    @tool
    async def get_system_status(device: Device = "") -> dict[str, Any]:
        """Hostname, model, serial, FortiOS version, and current CPU, memory and sessions."""
        client = registry.get(_opt(device))
        status = await client.monitor("system/status")
        try:
            # 'resource' takes a single name; a list is answered with HTTP 400.
            # Without it FortiOS returns every resource in one call.
            usage = _current(await client.monitor("system/resource/usage", interval="1-min"))
        except FortiOSError as e:
            usage = {"error": str(e)}
        version = ".".join(map(str, client.version)) if client.version else "unknown"
        return fit(clean({
            "fortios_version": version, "build": client.build, "serial": client.serial,
            "status": status, "resource_usage": usage,
        }), max_chars)

    @tool
    async def list_interfaces(
        device: Device = "", search: Search = "", start: Start = 0, limit: Limit = 25,
        vdom: Vdom = "",
    ) -> dict[str, Any]:
        """Interfaces and VLANs: link, IP, VLAN id, parent port, role, admin access, traffic."""
        client = registry.get(_opt(device))
        vd = _opt(vdom)
        live = _as_list(await client.monitor(
            "system/interface", vdom=vd, include_vlan="true", include_aggregate="true",
        ))
        extra = {}
        config: dict[str, dict] = {}
        try:
            for c in _as_list(await client.cmdb_get(
                "system/interface", vdom=vd, format=INTERFACE_FIELDS,
            )):
                config[c.get("name")] = c
        except FortiOSError as e:
            extra["config_error"] = str(e)

        rows = []
        for i in live:
            c = config.get(i.get("name"), {})
            ip = i.get("ip")
            rows.append({
                "name": i.get("name"), "alias": i.get("alias"),
                "link": i.get("link"),
                "ip": f"{ip}/{i.get('mask')}" if ip and ip != "0.0.0.0" else None,
                "speed": i.get("speed") or None,
                "type": c.get("type"), "parent": c.get("interface"),
                "vlanid": c.get("vlanid") or None, "role": c.get("role"),
                "allowaccess": c.get("allowaccess"),
                "admin_status": c.get("status"), "description": c.get("description"),
                "rx_bytes": i.get("rx_bytes"), "tx_bytes": i.get("tx_bytes"),
                "errors": (i.get("rx_errors") or 0) + (i.get("tx_errors") or 0) or None,
            })
        return paged(rows, start, limit, search, **extra)

    @tool
    async def get_routing_table(
        device: Device = "", search: Search = "", start: Start = 0, limit: Limit = 25,
        vdom: Vdom = "",
    ) -> dict[str, Any]:
        """Active IPv4 routing table (connected, static, OSPF, BGP...)."""
        client = registry.get(_opt(device))
        return paged(
            _as_list(await client.monitor("router/ipv4", vdom=_opt(vdom))),
            start, limit, search,
        )

    @tool
    async def list_firewall_policies(
        device: Device = "", search: Search = "",
        include_hit_counts: Annotated[bool, Field(description="Add hit count and last use.")] = False,
        unused_only: Annotated[bool, Field(description="Only policies with zero hits.")] = False,
        start: Start = 0, limit: Limit = 25, vdom: Vdom = "",
    ) -> dict[str, Any]:
        """Firewall policies in evaluation order (first match wins)."""
        client = registry.get(_opt(device))
        vd = _opt(vdom)
        policies = _as_list(await client.cmdb_get(
            "firewall/policy", vdom=vd, format=POLICY_FIELDS
        ))
        extra = {}
        if include_hit_counts or unused_only:
            try:
                stats = {
                    s.get("policyid"): s
                    for s in _as_list(await client.monitor("firewall/policy", vdom=vd))
                    if isinstance(s, dict)
                }
            except FortiOSError as e:
                if unused_only:
                    raise
                extra["hit_count_error"] = str(e)
            else:
                for p in policies:
                    s = stats.get(p.get("policyid"), {})
                    p.update({k: s.get(k) for k in ("hit_count", "bytes", "last_used")})
                if unused_only:
                    # Missing counter = unknown, not unused.
                    unknown = [p["policyid"] for p in policies if p["hit_count"] is None]
                    if unknown:
                        extra["policies_without_counter"] = unknown
                    policies = [p for p in policies if p["hit_count"] == 0]
        return paged(policies, start, limit, search, **extra)

    @tool
    async def get_firewall_policy(
        policy_id: Annotated[int, Field(description="Policy id.")],
        device: Device = "", vdom: Vdom = "",
    ) -> dict[str, Any]:
        """Full detail of one firewall policy, including security profiles."""
        client = registry.get(_opt(device))
        found = _as_list(await client.cmdb_get(
            f"firewall/policy/{policy_id}", vdom=_opt(vdom)
        ))
        if not found:
            raise FortiOSError(f"Policy {policy_id} not found")
        return fit(clean(found[0]), max_chars)

    @tool
    async def list_address_objects(
        device: Device = "", search: Search = "", start: Start = 0, limit: Limit = 25,
        vdom: Vdom = "",
    ) -> dict[str, Any]:
        """Address objects (subnet, FQDN, IP range, geography)."""
        client = registry.get(_opt(device))
        return paged(_as_list(await client.cmdb_get(
            "firewall/address", vdom=_opt(vdom),
            format="name|type|subnet|fqdn|start-ip|end-ip|country|comment",
        )), start, limit, search)

    @tool
    async def list_services(
        device: Device = "", search: Search = "", start: Start = 0, limit: Limit = 25,
        vdom: Vdom = "",
    ) -> dict[str, Any]:
        """Service objects (protocol and port ranges)."""
        client = registry.get(_opt(device))
        return paged(_as_list(await client.cmdb_get(
            "firewall.service/custom", vdom=_opt(vdom),
            format="name|protocol|tcp-portrange|udp-portrange|comment",
        )), start, limit, search)

    @tool
    async def get_vpn_status(
        device: Device = "", search: Search = "", start: Start = 0, limit: Limit = 25,
        vdom: Vdom = "",
    ) -> dict[str, Any]:
        """IPsec tunnels, site-to-site and remote users: up or down, phase 2, traffic."""
        client = registry.get(_opt(device))
        vd = _opt(vdom)
        tunnels = [_tunnel(t) for t in _as_list(await client.monitor("vpn/ipsec", vdom=vd))]
        extra: dict[str, Any] = {}
        if quirks.has_ssl_vpn(client.version, client.serial):
            try:
                extra["ssl_vpn"] = [
                    clean(u) for u in _as_list(await client.monitor("vpn/ssl", vdom=vd))
                ][:20]
            except EndpointNotFound:
                extra["ssl_vpn"] = "not available on this model/version"
            except FortiOSError as e:
                extra["ssl_vpn"] = {"error": str(e)}
        else:
            extra["ssl_vpn"] = "not available on this model/version"
        return paged(tunnels, start, limit, search, **extra)

    @tool
    async def search_sessions(
        device: Device = "",
        source_ip: Annotated[str, Field(description="Source IP or subnet.")] = "",
        destination_ip: Annotated[str, Field(description="Destination IP or subnet.")] = "",
        destination_port: Annotated[int, Field(description="Destination port; 0 = any.", ge=0, le=65535)] = 0,
        start: Start = 0, limit: Limit = 25, vdom: Vdom = "",
    ) -> dict[str, Any]:
        """Active IPv4 sessions filtered by source, destination and port."""
        client = registry.get(_opt(device))
        vd = _opt(vdom)
        src, dst = _opt(source_ip), _opt(destination_ip)
        src_net = _network(src, "source_ip") if src else None
        dst_net = _network(dst, "destination_ip") if dst else None

        await client.identify()
        path = quirks.endpoint("sessions", client.version)
        base = {"ip_version": "ipv4", "count": SESSION_SCAN, "summary": "true"}

        async def fetch(endpoint: str):
            params = dict(base)
            if endpoint == "firewall/session":
                # Narrow the scan on the device; the names are specific to this
                # endpoint. Subnets are only filtered locally.
                if src_net and src_net.num_addresses == 1:
                    params["source"] = str(src_net.network_address)
                if dst_net and dst_net.num_addresses == 1:
                    params["destination"] = str(dst_net.network_address)
                if destination_port:
                    params["destport"] = destination_port
            return await client.monitor(endpoint, vdom=vd, **params)

        try:
            results = await fetch(path)
        except EndpointNotFound:
            results = await fetch(
                "firewall/session" if path == "firewall/sessions" else "firewall/sessions"
            )

        raw = results.get("details", []) if isinstance(results, dict) else results
        raw = [r for r in raw or [] if isinstance(r, dict)]
        sessions = [_session(r) for r in raw]
        if sessions and not any(s["src"] and s["dst"] for s in sessions):
            raise FortiOSError(
                "Unknown session format on this FortiOS version. Fields: "
                + ", ".join(sorted(raw[0]))
            )
        # Never trust the device-side filter: FortiOS 8.0.3 may ignore it.
        found = [
            s for s in sessions
            if (not src_net or _in_net(s["src"], src_net))
            and (not dst_net or _in_net(s["dst"], dst_net))
            and (not destination_port or str(s["dport"]) == str(destination_port))
        ]
        extra: dict[str, Any] = {"scanned": len(sessions)}
        if len(sessions) >= SESSION_SCAN:
            extra["warning"] = (
                f"Only the first {SESSION_SCAN} sessions were read; there may be more matches."
            )
        return paged(found, start, limit, **extra)
