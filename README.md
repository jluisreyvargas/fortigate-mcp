# fortigate-mcp

An [MCP](https://modelcontextprotocol.io) (Model Context Protocol) server for
managing and monitoring **FortiGate firewalls** through the FortiOS REST API.

Connect your AI assistant (LM Studio, Claude Code, or any MCP client) to
one or more FortiGates and ask things like:

> *"Which firewall policies have never been hit?"*
> *"Is the IPsec tunnel to the branch office up?"*
> *"Show me all active sessions from 10.0.0.15."*

Initial setup (creating the API user and token on the FortiGate) is automated
over SSH — after that, everything runs over the REST API with a token.
SSH credentials are never stored.

## Features

**Tools for the model** (none of them can modify the FortiGate):

| Tool | What it does |
|---|---|
| `get_system_status` | Hostname, model, FortiOS version, CPU/memory/session usage |
| `list_interfaces` | Interfaces and VLANs: link, IP, VLAN id, parent, role, admin access, traffic |
| `get_routing_table` | Active IPv4 routing table (connected, static, OSPF, BGP, …) |
| `list_firewall_policies` | Policy list in evaluation order, optional hit counts, unused-only filter |
| `get_firewall_policy` | Full detail of a single policy |
| `list_address_objects` | Address objects (subnet, FQDN, range, geography) |
| `list_services` | Custom service objects |
| `get_vpn_status` | IPsec tunnel status (plus SSL VPN where the model still has it) |
| `search_sessions` | Session table search with src/dst/port filters |
| `plan_config` | Prepares a change from a CLI block and shows the difference. Does **not** apply it |

Lists are paged (`start`/`limit`, with `next_start` when there is more), searchable
(`search`) and capped by `max_response_chars`, so they fit in a small local model's
context.

**Roadmap:**
- Analysis tools (unused policies, shadowed rules, config audit)
- Optional SSH transport for `diagnose`/`execute` commands not exposed by REST

## Changing the configuration

The model can only *prepare* a change (`plan_config`). A person reviews and
applies it in a terminal with `fortigate-mcp-apply`, which uses a separate write
token, checks every change, refuses to touch the management interface and can
undo a whole plan. See **[docs/cambios.md](docs/cambios.md)** (in Spanish).

## FortiOS version support

Targets **FortiOS 7.0 – 8.0**, with best-effort support for **6.4**. Reading
has been tried on a FortiGate 60F with 8.0.3; writing, so far, only on a
simulated device.
Versions below 6.4 are rejected (end-of-life). The device version is detected
automatically from API responses; per-version differences live in one place
(`src/fortigate_mcp/quirks.py`).

## Quick start

```bash
# 1. Install (Python 3.11+)
git clone https://github.com/jluisreyvargas/fortigate-mcp.git
cd fortigate-mcp
python -m venv .venv
.venv/Scripts/activate          # Windows  (Linux/macOS: source .venv/bin/activate)
pip install -e .

# 2. Bootstrap your FortiGate (creates the API user over SSH, one time)
fortigate-mcp-bootstrap --host 192.168.1.99 --ssh-user admin \
    --trusthost 192.168.1.50 --name lab

# 3. Register with your MCP client (LM Studio: see docs/lm-studio.md), e.g. Claude Code
claude mcp add fortigate -- fortigate-mcp
```

Using **LM Studio** with a local model? See **[docs/lm-studio.md](docs/lm-studio.md)**
(in Spanish).

See the **[Usage Guide](docs/usage.md)** for full documentation: manual setup
without SSH, multi-device and multi-VDOM configuration, per-tool examples,
and troubleshooting.

## Security model

- **Read-only by default, at two layers**: the access profile created on the
  FortiGate only grants `read`, and `read_only: true` in the MCP config makes
  the client refuse any request other than GET. Pass `--read-write` to bootstrap
  only when you need write access.
- **Trusthost pinning**: with `--trusthost`, the token only works from the
  machine running the MCP server.
- **Certificate checked before the token is sent**: bootstrap pins the FortiGate's
  HTTPS certificate after you confirm its fingerprint, or uses your own CA
  (`--ca-cert`). The SSH host key is confirmed too.
- **No stored SSH credentials**: SSH is used once for bootstrap; only the API
  token is persisted, in a git-ignored file readable only by its owner.

## Credits

Fork of [irfanharis/fortigate-mcp](https://github.com/irfanharis/fortigate-mcp).

## Tests

```bash
pip install -e ".[dev]" && pytest
```

## License

MIT — see [LICENSE](LICENSE).
