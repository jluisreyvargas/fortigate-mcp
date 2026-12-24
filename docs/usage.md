# Usage Guide

This guide covers installation, FortiGate setup (automated and manual),
configuration, every available tool, and troubleshooting.

## Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [FortiGate setup](#fortigate-setup)
  - [Option A — automated bootstrap over SSH](#option-a--automated-bootstrap-over-ssh)
  - [Option B — manual setup](#option-b--manual-setup)
- [Configuration file](#configuration-file)
- [Connecting an MCP client](#connecting-an-mcp-client)
- [Tool reference](#tool-reference)
- [Multi-VDOM devices](#multi-vdom-devices)
- [Troubleshooting](#troubleshooting)

## Requirements

- Python **3.11+**
- A FortiGate running **FortiOS 6.4 or newer** (on 8.0, use 8.0.1 or newer)
- HTTPS admin access enabled on the FortiGate interface you will reach
  (`allowaccess https` on that interface)
- For automated bootstrap only: SSH access to the FortiGate
  (`allowaccess ssh`) and an admin account

## Installation

```bash
git clone https://github.com/jluisreyvargas/fortigate-mcp.git
cd fortigate-mcp

python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

pip install -e .
```

This installs two commands into the venv:

- `fortigate-mcp` — the MCP server (stdio transport)
- `fortigate-mcp-bootstrap` — one-time device setup over SSH

## FortiGate setup

The MCP server authenticates with a **REST API token** belonging to a
FortiOS *api-user*. You can create that user automatically (Option A) or by
hand (Option B).

### Option A — automated bootstrap over SSH

```bash
fortigate-mcp-bootstrap --host 192.168.1.99 --ssh-user admin \
    --trusthost 192.168.1.50 --name lab
```

You will be prompted for the SSH password. The tool then:

0. Shows the HTTPS certificate fingerprint and, once you accept it, pins it
1. Connects over SSH (asking you to confirm a new host key) and detects the
   FortiOS version and VDOM mode
2. Creates a **read-only access profile** named `mcp_profile`
3. Creates an **api-user** named `mcp-api`, restricted to `--trusthost`
4. Runs `execute api-user generate-key` and captures the token
5. Verifies the token against the REST API
6. Saves the device to the config file

The SSH password is used only for this session and never written anywhere. From
FortiOS 7.6.5 on, the FortiGate asks for it again when saving the api-user; the
tool answers with the password you already typed.

All options:

| Option | Default | Description |
|---|---|---|
| `--host` | *(required)* | FortiGate IP or hostname |
| `--ssh-port` | `22` | SSH port |
| `--ssh-user` | `admin` | SSH admin account |
| `--api-port` | `443` | HTTPS admin port (sometimes 8443/4443) |
| `--name` | value of `--host` | Device name used in the config and in tool calls |
| `--api-user` | `mcp-api` | Name of the api-user to create |
| `--profile` | `mcp_profile` | Name of the access profile to create |
| `--vdom` | `root` | VDOM the api-user belongs to; ignored when VDOMs are disabled |
| `--trusthost` | *(none)* | IP or CIDR allowed to use the token. **Strongly recommended.** |
| `--ask-token` | off | Use an existing api-user: ask for its token, no SSH |
| `--ca-cert` | *(none)* | CA that signed the HTTPS certificate; replaces pinning, hostname is checked |
| `--read-write` | off | Grant read-write on firewall/network/VPN groups (needed for Phase 2 write tools) |

Run it again with a different `--host`/`--name` to add more devices to the
same config.

### Option B — manual setup

If you prefer not to give the tool SSH access, create the api-user yourself
on the FortiGate CLI (or GUI under *System → Administrators → REST API Admin*):

```text
config system accprofile
    edit "mcp_profile"
        set sysgrp read
        set fwgrp read
        set netgrp read
        set vpngrp read
        set utmgrp read
        set loggrp read
    next
end

config system api-user
    edit "mcp-api"
        set accprofile "mcp_profile"
        config trusthost
            edit 1
                set ipv4-trusthost 192.168.1.50 255.255.255.255
            next
        end
    next
end

execute api-user generate-key mcp-api
```

Copy the printed API key (it is shown only once) and register the device. This
asks for the token, checks it and saves it, without using SSH:

```bash
fortigate-mcp-bootstrap --name lab --host 192.168.1.99 --ask-token
```

Or copy `config.example.yaml` to `config.yaml` and fill in `host` and `token`.

> On multi-VDOM devices, wrap the commands above in `config global` … `end`
> and add `set vdom "root"` to the api-user. Without VDOMs the CLI rejects that line.

## Configuration file

The config is searched in this order:

1. Path in the `FORTIGATE_MCP_CONFIG` environment variable
2. `./config.yaml` (current working directory)
3. `~/.fortigate-mcp/config.yaml`

Format:

```yaml
read_only: true          # refuse anything other than GET requests
max_response_chars: 12000  # size limit of each tool answer

devices:
  lab:                   # device name — used as the `device` parameter in tools
    host: 192.168.1.99
    port: 443            # HTTPS admin port
    token: "xxxxxxxxxx"  # REST API token
    pinned_cert: certs/lab.pem  # the FortiGate's own certificate (relative to this file)
    vdom: null           # default VDOM for requests; null = api-user's vdom

  office:
    host: 10.0.0.1
    port: 4443
    token: "yyyyyyyyyy"
    ca_cert: ~/my-ca.pem # or the CA that signed it
    vdom: root
```

**The config file contains secrets.** It is git-ignored by default — keep it
that way.

## Connecting an MCP client

### Claude Code

```bash
claude mcp add fortigate -- /path/to/fortigate-mcp/.venv/Scripts/fortigate-mcp.exe
# or, if installed globally / venv on PATH:
claude mcp add fortigate -- fortigate-mcp
```

### Claude Desktop (or any JSON-configured client)

```json
{
  "mcpServers": {
    "fortigate": {
      "command": "/path/to/fortigate-mcp/.venv/Scripts/fortigate-mcp.exe"
    }
  }
}
```

If your config file is not in one of the default locations, add:

```json
      "env": { "FORTIGATE_MCP_CONFIG": "/path/to/config.yaml" }
```

## Tool reference

Parameters shared by the tools (all optional):

- `device`: device name from the config. **Omit it when only one device is
  configured**; required when there are several.
- `vdom`: target VDOM (where applicable). Omit to use the device default.
- `search`, `start`, `limit` (lists only): text filter and paging. When the
  answer includes `next_start`, call again with that `start` for the rest.

### `get_system_status`

Hostname, model, serial, FortiOS version, plus current CPU, memory,
and session usage.

> *"What firmware is the lab firewall running and how loaded is it?"*

### `list_interfaces`

All interfaces (physical, VLAN, aggregate) with link status, IP/mask, speed,
VLAN id, parent interface, role, admin access and traffic counters.

> *"Which interfaces are down on the office FortiGate?"*

### `get_routing_table`

The active IPv4 routing table: connected, static, and dynamic routes with
distance/metric and outgoing interface.

> *"Which route does 8.8.8.8 take?"*

### `list_firewall_policies`

Policies in **evaluation order** with compact fields (interfaces, addresses,
services, action, NAT, logging). Set `include_hit_counts: true` to merge in
hit count, bytes, and last-used from the monitor API, or `unused_only: true` for
policies with zero hits.

> *"List policies that have zero hits."*

### `get_firewall_policy`

Every cmdb field of one policy, by `policy_id` — including security profiles,
schedule, and advanced options not shown in the list view.

### `list_address_objects`

Address objects with type and value (subnet, FQDN, IP range, geography).

### `list_services`

Custom service objects with protocol and TCP/UDP port ranges.

### `get_vpn_status`

IPsec tunnels with up/down state, phase 2 and traffic. `ssl_vpn` lists connected
SSL VPN users, or says it is not available: the 40F and 60F have no SSL VPN from
FortiOS 7.6.0 on.

> *"Is the tunnel to HQ up?"*

### `search_sessions`

Search the live session table. Filters: `source_ip`, `destination_ip`,
`destination_port`; the IP filters accept subnets. Up to 1000 sessions are read and
filtered by the server itself, because FortiOS 8.0.3 may ignore the filters. The
answer carries a `warning` when there may be more.

> *"Show sessions from 10.0.0.15 to port 445."*

## Multi-VDOM devices

- Bootstrap detects multi-VDOM mode automatically and creates the api-user
  in the global context.
- The api-user is bound to one VDOM (`--vdom`, default `root`). Requests
  default to that VDOM.
- Pass the `vdom` parameter on a per-tool-call basis to query another VDOM —
  the api-user's access profile must permit it.

## Troubleshooting

**`401 Unauthorized`**
The token is wrong or revoked, or you are calling from an IP that is not in
the api-user's trusthost list. Regenerate with
`execute api-user generate-key mcp-api` and update the config.

**`403 Forbidden`**
The access profile lacks permission for that endpoint. Extend the relevant
group (e.g. `set fwgrp read`) in `config system accprofile`.

**`Cannot connect` / timeout**
- Is HTTPS admin access enabled on that interface? (`allowaccess https`)
- Is the admin port right? Check `config system global → admin-sport`
  and point `port:` in the config (or `--api-port`) at it.
- Any firewall between this machine and the FortiGate?

**`404` on an endpoint**
Usually a FortiOS version difference. Check the device version with
`get_system_status`; if the endpoint exists on your version under another
path, please open an issue so it can be mapped in `quirks.py`.

**Bootstrap hangs or fails to parse output**
FortiGate CLI output varies slightly between versions. Run with a standard
admin account (no custom CLI profile), and if it still fails, fall back to
[manual setup](#option-b--manual-setup) — then open an issue with your
FortiOS version.

**Certificate errors**
The FortiGate's certificate is not the pinned one. If you changed or reset it,
run bootstrap again and compare the fingerprint. `verify_ssl: false` disables the
check, but then the token could be sent to an impostor: use it only for testing.
