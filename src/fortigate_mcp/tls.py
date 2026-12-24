"""TLS verification for FortiGates, which often use a self-signed certificate."""
from __future__ import annotations

import hashlib
import ssl
from pathlib import Path


def build_verify(
    verify_ssl: bool = True,
    ca_cert: Path | None = None,
    pinned_cert: Path | None = None,
) -> ssl.SSLContext | bool:
    """Value for httpx's `verify`. Checks happen in the TLS handshake, i.e.
    before the API token is sent."""
    if not verify_ssl:
        return False
    if pinned_cert:
        # Trust exactly this certificate. The name is irrelevant: a FortiGate's
        # default certificate carries its serial number, not its IP.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        ctx.load_verify_locations(cafile=str(pinned_cert))
        return ctx
    if ca_cert:
        return ssl.create_default_context(cafile=str(ca_cert))
    return True


def fetch_certificate(host: str, port: int, timeout: float = 15.0) -> str:
    return ssl.get_server_certificate((host, port), timeout=timeout)


def fingerprint(pem: str) -> str:
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))
