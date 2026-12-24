"""TLS pinning, config parsing and the SSH bootstrap."""
import asyncio
import datetime
import http.server
import json
import os
import ssl
import threading

import paramiko
import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from fortigate_mcp import bootstrap, tls
from fortigate_mcp.client import FortiGateClient, FortiOSError
from fortigate_mcp.config import ConfigError, DeviceConfig, load_config

ENVELOPE = {"version": "v8.0.3", "serial": "FGT60F0", "results": {"hostname": "FG-A"}}


def make_cert(tmp_path, name):
    """Self-signed certificate named after a serial number, like a FortiGate."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FGT60FTK00000001")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256())
    )
    pem = tmp_path / f"{name}.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile = tmp_path / f"{name}.key"
    keyfile.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return pem, keyfile


@pytest.fixture
def server(tmp_path):
    pem, key = make_cert(tmp_path, "device")
    tokens = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            tokens.append(self.headers["Authorization"])
            body = json.dumps(ENVELOPE).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1], pem, tokens
    httpd.shutdown()


def get_status(port, **kw):
    client = FortiGateClient(DeviceConfig("a", "127.0.0.1", "secret", port=port, **kw))
    return asyncio.run(client.monitor("system/status"))


def test_pinned_certificate_accepted(server):
    port, pem, _ = server
    assert get_status(port, pinned_cert=pem) == {"hostname": "FG-A"}


def test_impostor_never_receives_the_token(server, tmp_path):
    port, _, tokens = server
    other, _ = make_cert(tmp_path, "other")
    for kw in ({"pinned_cert": other}, {}):
        with pytest.raises(FortiOSError, match="certificate"):
            get_status(port, **kw)
    assert tokens == []


def test_config(tmp_path):
    f = tmp_path / "config.yaml"
    f.write_text("devices:\n  a: {host: h, token: t, pinned_cert: certs/a.pem}\n  b: {host: h}\n")
    cfg = load_config(f)
    assert cfg.read_only and list(cfg.devices) == ["a"]
    assert cfg.devices["a"].verify_ssl and cfg.devices["a"].pinned_cert == tmp_path / "certs/a.pem"
    assert "token='t'" not in repr(cfg)
    f.write_text('read_only: "false"\n')
    with pytest.raises(ConfigError):
        load_config(f)


# --- bootstrap against a simulated FortiGate CLI ---------------------------
class FakeCLI(paramiko.ServerInterface):
    def __init__(self):
        self.shell = threading.Event()

    def check_auth_password(self, user, password):
        return paramiko.AUTH_SUCCESSFUL if password == "pw" else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *a):
        return True

    def check_channel_shell_request(self, channel):
        self.shell.set()
        return True


@pytest.fixture
def ssh_server(request):
    # What the CLI prints after a correct/incorrect re-authentication.
    param = getattr(request, "param", "pw")
    leftover = param == "leftover"
    admin_password = "pw" if leftover else param
    import socket
    sock = socket.create_server(("127.0.0.1", 0))
    commands = []

    def serve():
        nonlocal leftover
        conn, _ = sock.accept()
        transport = paramiko.Transport(conn)
        transport.add_server_key(paramiko.ECDSAKey.generate())
        cli = FakeCLI()
        transport.start_server(server=cli)
        chan = transport.accept(10)
        if chan is None:
            return
        cli.shell.wait(5)
        chan.send("FG-A # ")
        buf, depth = "", 0
        while data := chan.recv(1024):
            buf += data.decode()
            while "\n" in buf:
                cmd, buf = buf.split("\n", 1)
                commands.append(cmd)
                depth += {"config": 1, "end": -1}.get(cmd.split(" ")[0], 0)
                out = cmd + "\r\n"
                if cmd == "get system status":
                    out += "Version: FortiGate-60F v8.0.3,build0253\r\nVirtual domain configuration: disable\r\n"
                if cmd == "abort":  # 8.0.3 only knows it inside an entry
                    out += "Unknown action 0\r\n"
                if cmd.startswith("diagnose sys cmdb force-delete-temp"):
                    leftover = False
                if cmd == 'edit "mcp-api"' and leftover:  # as printed by 8.0.3
                    out += ("A temporary entry with the same name already exists.\r\n"
                            "Invalid table entry name 'mcp-api'!\r\nCommand fail. Return code 1\r\n")
                if cmd.startswith("set vdom"):  # real 60F on 8.0.3 without VDOMs
                    out += "\r\ncommand parse error before 'vdom'\r\nCommand fail. Return code -61\r\n"
                if (cmd == "next" and "config system api-user" in commands and depth == 1) \
                        or cmd.startswith("execute api-user"):
                    # FortiOS 7.6.5+ confirms the administrator's identity.
                    chan.send(out + "Please enter current administrator password: ")
                    out = ""
                    while "\n" not in buf:
                        buf += chan.recv(1024).decode()
                    typed, buf = buf.split("\n", 1)
                    if typed != admin_password:
                        chan.send("\r\nPlease enter current administrator password: ")
                        continue
                    out = "\r\n"
                if cmd.startswith("execute api-user"):
                    out += "New API key: tok123\r\n"
                chan.send(out + "FG-A # ")

    threading.Thread(target=serve, daemon=True).start()
    yield sock.getsockname()[1], commands
    sock.close()


def run_bootstrap(monkeypatch, tmp_path, ports, answer="y", secret="pw", extra=()):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("FORTIGATE_MCP_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("builtins.input", lambda *_: answer)
    monkeypatch.setattr("getpass.getpass", lambda *_: secret)
    monkeypatch.setattr("sys.argv", [
        "x", "--host", "127.0.0.1", "--ssh-port", str(ports[0]), "--api-port", str(ports[1]),
        "--name", "fg-a", "--trusthost", "10.1.99.50", *extra])
    bootstrap.main()


def test_bootstrap_end_to_end(monkeypatch, tmp_path, ssh_server, server, capsys):
    run_bootstrap(monkeypatch, tmp_path, (ssh_server[0], server[0]))
    path = tmp_path / ".fortigate-mcp" / "config.yaml"
    dev = yaml.safe_load(path.read_text())["devices"]["fg-a"]
    assert dev["vdom"] is None
    assert dev["token"] == "tok123" and dev["verify_ssl"] is True
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert "set ipv4-trusthost 10.1.99.50 255.255.255.255" in ssh_server[1]
    assert not any("read-write" in c for c in ssh_server[1])
    assert (path.parent / "known_hosts").is_file()
    out = capsys.readouterr().out
    assert "OK" in out and "tok123" not in out
    assert server[2] == ["Bearer tok123"]


@pytest.mark.parametrize("ssh_server", ["different"], indirect=True)
def test_bootstrap_stops_if_reauthentication_is_rejected(monkeypatch, tmp_path, ssh_server, server):
    with pytest.raises(SystemExit, match="rejected the admin password") as e:
        run_bootstrap(monkeypatch, tmp_path, (ssh_server[0], server[0]))
    assert "pw" not in str(e.value).split()
    assert not (tmp_path / ".fortigate-mcp" / "config.yaml").exists()


@pytest.mark.parametrize("ssh_server", ["leftover"], indirect=True)
def test_bootstrap_recovers_from_an_interrupted_run(monkeypatch, tmp_path, ssh_server, server):
    run_bootstrap(monkeypatch, tmp_path, (ssh_server[0], server[0]))
    cmds = ssh_server[1]
    i = cmds.index("diagnose sys cmdb force-delete-temp system.api-user mcp-api")
    assert cmds[i - 1] == "end" and cmds[i + 1] == "config system api-user"
    assert (tmp_path / ".fortigate-mcp" / "config.yaml").exists()


def test_ask_token_never_uses_ssh(monkeypatch, tmp_path, server, capsys):
    run_bootstrap(monkeypatch, tmp_path, (1, server[0]), secret=" tok-gui ", extra=["--ask-token"])
    path = tmp_path / ".fortigate-mcp" / "config.yaml"
    assert yaml.safe_load(path.read_text())["devices"]["fg-a"]["token"] == "tok-gui"
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert "tok-gui" not in capsys.readouterr().out
    assert load_config(path).devices["fg-a"].pinned_cert.is_file()


def test_ask_token_bad_token_saves_nothing(monkeypatch, tmp_path, server):
    def reject(*a):
        request = bootstrap.httpx.Request("GET", "https://x")
        raise bootstrap.httpx.HTTPStatusError(
            "x", request=request, response=bootstrap.httpx.Response(401, request=request))
    monkeypatch.setattr(bootstrap, "verify_api", reject)
    with pytest.raises(SystemExit, match="Trusted Hosts"):
        run_bootstrap(monkeypatch, tmp_path, (1, server[0]), extra=["--ask-token"])
    assert not (tmp_path / ".fortigate-mcp" / "config.yaml").exists()


def test_reauth_prompt_detection():
    assert bootstrap.REAUTH_RE.search("next\r\nPlease enter current administrator password: ")
    assert not bootstrap.REAUTH_RE.search("set password x\r\nFG-A (admin) # ")


def test_bootstrap_rejected_certificate_changes_nothing(monkeypatch, tmp_path, ssh_server, server):
    with pytest.raises(SystemExit):
        run_bootstrap(monkeypatch, tmp_path, (ssh_server[0], server[0]), answer="n")
    assert ssh_server[1] == [] and not (tmp_path / ".fortigate-mcp").exists()


def test_trusthost_and_fingerprint(tmp_path):
    assert "set ipv4-trusthost 10.1.99.0 255.255.255.0" in bootstrap.api_user_commands(
        "u", "p", "root", "10.1.99.7/24")
    assert 'set vdom "root"' in bootstrap.api_user_commands("u", "p", "root", None)
    pem, _ = make_cert(tmp_path, "x")
    assert len(tls.fingerprint(pem.read_text())) == 95
