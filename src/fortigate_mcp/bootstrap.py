"""One-time bootstrap over SSH: create an access profile + api-user, generate
the API token, verify the REST API, then save the device to config.yaml.

SSH credentials are only used for the duration of this process and are never
persisted.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import ipaddress
import os
import re
import sys
import time
from pathlib import Path

import httpx
import paramiko
import yaml

from . import quirks
from .config import ConfigError, default_config_path, find_config_path
from .tls import build_verify, fetch_certificate, fingerprint

PROMPT_RE = re.compile(r"[#$] $")
MORE_MARKER = "--More--"
ERROR_RE = re.compile(
    r"command fail|command parse error|unknown action|entry not found|node_check_object fail"
    r"|(?:incorrect|invalid|wrong) password|password is incorrect|permission denied",
    re.I,
)
# FortiOS 7.6.5+ asks for the admin's own password again when an administrator
# or api-user is saved ("Please enter current administrator password:").
REAUTH_RE = re.compile(r"(?:^|\n)[^\n]*\b(?:enter|confirm)\b[^\n]*\bpassword\b[^\n]*:\s*$", re.I)
NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,35}")


def confirm(question: str) -> bool:
    return input(f"{question} [y/N]: ").strip().lower() in ("y", "yes", "s", "si", "sí")


class _AskHostKey(paramiko.MissingHostKeyPolicy):
    """Show an unknown SSH host key and store it only if the user accepts it.

    The admin password is sent right after this check, so accepting any key
    silently would hand it to whoever answers on that IP.
    """

    def __init__(self, store: Path):
        self.store = store

    def missing_host_key(self, client, hostname, key):
        digest = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        print(f"      New SSH host key for {hostname}: {key.get_name()} SHA256:{digest}")
        if not confirm("      Trust this SSH key?"):
            raise paramiko.SSHException("SSH host key rejected by the user")
        keys = client.get_host_keys()
        keys.add(hostname, key.get_name(), key)
        self.store.parent.mkdir(parents=True, exist_ok=True)
        keys.save(str(self.store))


# ----------------------------------------------------------------------
# SSH plumbing
# ----------------------------------------------------------------------
def open_shell(host: str, port: int, user: str, password: str):
    ssh = paramiko.SSHClient()
    store = default_config_path().parent / "known_hosts"
    if store.is_file():
        ssh.load_host_keys(str(store))
    ssh.set_missing_host_key_policy(_AskHostKey(store))
    ssh.connect(
        host, port=port, username=user, password=password,
        look_for_keys=False, allow_agent=False, timeout=15,
    )
    shell = ssh.invoke_shell(width=200)
    first = _read_until_prompt(shell, timeout=10)  # banner + initial prompt
    if re.search(r"press 'a' to accept", first, re.I):  # post-login banner
        shell.send("a")
        first = _read_until_prompt(shell, timeout=10)
    if not PROMPT_RE.search(first):
        ssh.close()
        raise RuntimeError(
            "No CLI prompt after login. Log in once by hand: the FortiGate may "
            "be asking for a password change."
        )
    return ssh, shell


def _read_until_prompt(shell, timeout: float = 15.0) -> str:
    """Read output until the CLI prompt appears; auto-handle --More-- paging."""
    buf = ""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if shell.recv_ready():
            buf += shell.recv(65535).decode("utf-8", errors="replace")
            deadline = time.time() + timeout
            if buf.rstrip("\r\n ").endswith(MORE_MARKER.rstrip()) or MORE_MARKER in buf[-20:]:
                shell.send(" ")
                buf = buf.replace(MORE_MARKER, "")
                continue
            if PROMPT_RE.search(buf) or REAUTH_RE.search(buf):
                return buf
        else:
            time.sleep(0.1)
    return buf  # timed out — return what we have, caller decides


def _mask(text: str) -> str:
    """Hide anything that could be an API key."""
    return re.sub(r"[A-Za-z0-9]{20,}", "****", text)


def run_cmd(shell, cmd: str, timeout: float = 15.0, password: str | None = None) -> str:
    """Run one CLI command. `password` is only used to answer FortiOS when it
    asks the administrator to confirm their identity, and only once."""
    shell.send(cmd + "\n")
    out = _read_until_prompt(shell, timeout=timeout)
    if REAUTH_RE.search(out):
        if password is None:
            raise RuntimeError(f"The FortiGate asked for a password after: {cmd}")
        shell.send(password + "\n")
        answer = _read_until_prompt(shell, timeout=timeout).replace(password, "****")
        if REAUTH_RE.search(answer):
            raise RuntimeError(f"The FortiGate rejected the admin password after: {cmd}")
        out += answer
    if not PROMPT_RE.search(out):
        last = _mask(out.strip().splitlines()[-1]) if out.strip() else "(nothing)"
        raise RuntimeError(
            f"Timed out waiting for the FortiGate after: {cmd}\n  Last line received: {last}"
        )
    if ERROR_RE.search(out):
        raise RuntimeError(f"Command failed on the FortiGate:\n  {cmd}\n{_mask(out)}")
    return out


def run_block(shell, lines: list[str], password: str | None = None) -> str:
    return "".join(run_cmd(shell, line, password=password) for line in lines)


# ----------------------------------------------------------------------
# Bootstrap steps
# ----------------------------------------------------------------------
def detect_device(shell) -> tuple[quirks.Version, bool]:
    """Get the FortiOS version and whether the device runs multi-VDOM mode."""
    out = run_cmd(shell, "get system status")
    version = quirks.parse_version(out)
    if version is None:
        raise RuntimeError(f"Could not parse the FortiOS version from:\n{out}")
    quirks.check_supported(version)
    multi_vdom = bool(
        re.search(r"Virtual domain configuration:\s*(multiple|enable|split-task)", out)
    )
    return version, multi_vdom


def accprofile_commands(profile_name: str, read_write: bool) -> list[str]:
    rw = "read-write" if read_write else "read"
    return [
        "config system accprofile",
        f'edit "{profile_name}"',
        "set sysgrp read",
        f"set fwgrp {rw}",
        f"set netgrp {rw}",
        f"set vpngrp {rw}",
        "set utmgrp read",
        "set loggrp read",
        "next",
        "end",
    ]


def api_user_commands(
    api_user: str, profile_name: str, vdom: str | None, trusthost: str | None
) -> list[str]:
    lines = [
        "config system api-user",
        f'edit "{api_user}"',
        f'set accprofile "{profile_name}"',
    ]
    if vdom:  # the CLI rejects this field when VDOMs are disabled
        lines.append(f'set vdom "{vdom}"')
    if trusthost:
        net = ipaddress.IPv4Network(trusthost, strict=False)
        lines += [
            "config trusthost",
            "edit 1",
            f"set ipv4-trusthost {net.network_address} {net.netmask}",
            "next",
            "end",
        ]
    lines += ["next", "end"]
    return lines


def create_api_user(shell, api_user: str, commands: list[str], password: str) -> None:
    """Create the api-user, clearing a half-made one left by an interrupted run."""
    try:
        run_block(shell, commands, password=password)
    except RuntimeError as e:
        if "temporary entry with the same name" not in str(e):
            raise
        print(f"      An interrupted run left an unsaved '{api_user}' entry on the FortiGate.")
        if not confirm("      Delete that temporary entry and create it again?"):
            raise
        run_cmd(shell, "end")  # back to the top level; no entry was opened
        run_cmd(
            shell, f"diagnose sys cmdb force-delete-temp system.api-user {api_user}",
            password=password,
        )
        run_block(shell, commands, password=password)


def leave_cleanly(shell) -> None:
    """After an error, drop unsaved edits so no temporary entry is left behind."""
    try:
        shell.send("\x03")  # cancels a pending question
        _read_until_prompt(shell, timeout=3)
        shell.send("abort\n")
        _read_until_prompt(shell, timeout=3)
    except OSError:
        pass  # connection already gone


def generate_key(shell, api_user: str, password: str | None = None) -> str:
    out = run_cmd(shell, f"execute api-user generate-key {api_user}", password=password)
    m = re.search(r"New API key:\s*(\S+)", out)
    if not m:
        raise RuntimeError(
            "No token found in the generate-key output. Create it by hand "
            f"(docs/usage.md, option B).\n{_mask(out)}"
        )
    return m.group(1)


def verify_api(host: str, api_port: int, token: str, verify) -> dict:
    resp = httpx.get(
        f"https://{host}:{api_port}/api/v2/monitor/system/status",
        headers={"Authorization": f"Bearer {token}"},
        verify=verify, timeout=15,
    )
    resp.raise_for_status()
    return resp.json()


def write_private(path: Path, text: str) -> None:
    """Atomic write, readable only by the owner from the first byte."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def save_device(path: Path, name: str, device: dict) -> None:
    raw = {}
    if path.is_file():
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    raw.setdefault("read_only", True)
    raw["devices"] = raw.get("devices") or {}
    raw["devices"][name] = device
    write_private(path, yaml.safe_dump(raw, sort_keys=False, allow_unicode=True))


# ----------------------------------------------------------------------
def main() -> None:
    ap = argparse.ArgumentParser(
        prog="fortigate-mcp-bootstrap",
        description="Initial setup: create an API user on the FortiGate over "
        "SSH and save its token to the fortigate-mcp config.",
    )
    ap.add_argument("--host", required=True, help="FortiGate IP/hostname")
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--ssh-user", default="admin")
    ap.add_argument("--api-port", type=int, default=443, help="HTTPS admin (GUI) port")
    ap.add_argument("--name", help="Device name in the config (default: --host)")
    ap.add_argument("--api-user", default="mcp-api", help="Name of the api-user to create")
    ap.add_argument("--profile", default="mcp_profile", help="Name of the access profile to create")
    ap.add_argument("--vdom", default="root", help="VDOM for the api-user (ignored when VDOMs are disabled)")
    ap.add_argument(
        "--trusthost",
        help="IP of the machine running the MCP server (e.g. 192.168.1.50 or "
        "192.168.1.0/24). Strongly recommended; without it the API token can "
        "be used from any IP.",
    )
    ap.add_argument(
        "--read-write", action="store_true",
        help="Grant read-write permission (fwgrp/netgrp/vpngrp). Default: read-only.",
    )
    ap.add_argument(
        "--ca-cert", type=Path,
        help="CA certificate that signed the FortiGate's HTTPS certificate. "
        "Without it, the certificate the FortiGate shows now is pinned.",
    )
    ap.add_argument(
        "--ask-token", action="store_true",
        help="Use an api-user you already created in the GUI: asks for its token "
        "and does not connect over SSH or change anything on the FortiGate.",
    )
    args = ap.parse_args()

    name = args.name or args.host
    for label, value in (("--name", name), ("--api-user", args.api_user),
                         ("--profile", args.profile), ("--vdom", args.vdom)):
        if not NAME_RE.fullmatch(value):
            ap.error(f"{label}: use only letters, digits, '.', '_' and '-' (max 35)")
    if args.trusthost:
        try:
            ipaddress.IPv4Network(args.trusthost, strict=False)
        except ValueError as e:
            ap.error(f"--trusthost: {e}")
    if args.ca_cert and not args.ca_cert.is_file():
        ap.error(f"--ca-cert: file not found: {args.ca_cert}")
    try:
        path = find_config_path() or default_config_path()
    except ConfigError as e:
        ap.error(str(e))

    # Settle trust in the HTTPS certificate first: nothing is changed on the
    # FortiGate if this step fails.
    print(f"[0/6] Reading the HTTPS certificate of {args.host}:{args.api_port} ...")
    device = {"host": args.host, "port": args.api_port, "token": "", "verify_ssl": True}
    if args.ca_cert:
        device["ca_cert"] = str(args.ca_cert.resolve())
        verify = build_verify(ca_cert=args.ca_cert)
    else:
        try:
            pem = fetch_certificate(args.host, args.api_port)
        except OSError as e:
            sys.exit(f"      Cannot read it: {e}. Check HTTPS admin access and --api-port.")
        print(f"      SHA-256 {fingerprint(pem)}")
        print("      Compare it with the one your browser shows for the FortiGate GUI.")
        if not confirm("      Trust this certificate?"):
            sys.exit("Cancelled. Nothing was changed on the FortiGate.")
        cert_path = path.parent / "certs" / f"{name}.pem"
        write_private(cert_path, pem)
        device["pinned_cert"] = str(cert_path.resolve())
        verify = build_verify(pinned_cert=cert_path)
    if args.ask_token:
        token = getpass.getpass("API token (nothing is shown while you paste): ").strip()
        if not token:
            sys.exit("No token entered. Nothing was saved.")
        print("Checking the token ...")
        try:
            data = verify_api(args.host, args.api_port, token, verify)
        except httpx.HTTPStatusError as e:
            code = e.response.status_code
            why = {
                401: "wrong token, or this computer's IP is not in the user's Trusted Hosts",
                403: "the administrator profile does not allow reading the system status",
            }.get(code, "unexpected answer")
            sys.exit(f"ERROR: HTTP {code}: {why}. Nothing was saved.")
        except (httpx.HTTPError, ValueError) as e:
            sys.exit(f"ERROR: {e}. Nothing was saved.")
        print(f"      OK: {data.get('results', {}).get('hostname', '?')} "
              f"responded via the API ({data.get('version', '?')}).")
        # Without VDOMs or with a single-VDOM user, FortiOS picks the VDOM itself.
        device["token"], device["vdom"] = token, None
        save_device(path, name, device)
        print(f"\nDone. Device '{name}' saved to {path} (owner-only)")
        return

    password = getpass.getpass(f"SSH password for {args.ssh_user}@{args.host}: ")

    print(f"[1/6] Connecting over SSH to {args.host}:{args.ssh_port} ...")
    ssh, shell = open_shell(args.host, args.ssh_port, args.ssh_user, password)
    try:
        print("[2/6] Detecting version and VDOM mode ...")
        version, multi_vdom = detect_device(shell)
        ver_str = ".".join(map(str, version))
        print(f"      FortiOS v{ver_str}, multi-vdom={multi_vdom}")

        vdom = args.vdom if multi_vdom else None
        if multi_vdom:
            run_cmd(shell, "config global")

        print(f"[3/6] Creating access profile '{args.profile}' "
              f"({'read-write' if args.read_write else 'read-only'}) ...")
        run_block(shell, accprofile_commands(args.profile, args.read_write))

        print(f"[4/6] Creating api-user '{args.api_user}' ({f'vdom={vdom}' if vdom else 'no VDOMs'}"
              + (f", trusthost={args.trusthost}" if args.trusthost else ", NO trusthost")
              + ") ...")
        if not args.trusthost:
            print("      WARNING: without --trusthost the token can be used from any IP.")
        create_api_user(
            shell, args.api_user,
            api_user_commands(args.api_user, args.profile, vdom, args.trusthost),
            password,
        )

        print("[5/6] Generating API token ...")
        token = generate_key(shell, args.api_user, password=password)

        if multi_vdom:
            run_cmd(shell, "end")
    except RuntimeError as e:
        leave_cleanly(shell)
        sys.exit(f"\nERROR: {e}\n\nNo token was saved.")
    finally:
        ssh.close()
        del password

    print(f"[6/6] Verifying the REST API at https://{args.host}:{args.api_port} ...")
    try:
        data = verify_api(args.host, args.api_port, token, verify)
        print(f"      OK — {data.get('results', {}).get('hostname', '?')} "
              f"responded via the API ({data.get('version', '?')}).")
    except Exception as e:
        print(f"      API verification FAILED: {e}")
        print("      The token was saved anyway. Check: HTTPS admin access on "
              "the interface, trusthost, and --api-port (sometimes 8443/4443).")

    device["token"] = token
    device["vdom"] = vdom
    save_device(path, name, device)
    print(f"\nDone. Device '{name}' and its token saved to {path} (owner-only)")
    print("\nRegister it in your MCP client. For LM Studio see docs/lm-studio.md.")


if __name__ == "__main__":
    sys.exit(main())
