"""FortiOS version differences are concentrated in this module.

Principle: one client for every version; only endpoints/fields that actually
changed between releases are mapped here. When a new difference is found in
the field, add an entry to ENDPOINTS — do not fork the client.
"""
from __future__ import annotations

import re

Version = tuple[int, int, int]

MIN_SUPPORTED: Version = (6, 4, 0)

# key -> list of (min_version, path). The path with the highest min_version
# that is still <= the device version wins.
ENDPOINTS: dict[str, list[tuple[Version, str]]] = {
    # The two session endpoints use DIFFERENT filter names (source/destination/
    # destport vs srcaddr/dstaddr/dstport). FortiOS 8.0.3 also lists a known
    # issue (1267118) where /firewall/sessions ignores filters, so results are
    # always filtered again on our side.
    "sessions": [
        ((6, 4, 0), "firewall/session"),
        ((8, 0, 0), "firewall/sessions"),
    ],
}

# Models with no SSL VPN at all (neither tunnel nor web mode), by serial prefix.
# On the other models tunnel mode is gone from 7.6.3 on, but web mode survives
# as "Agentless VPN", so the endpoint is still worth querying there.
_NO_SSL_VPN: list[tuple[Version, re.Pattern[str]]] = [
    ((7, 6, 0), re.compile(r"^(FGT|FWF)(40F|60F|61F)")),
    ((7, 6, 3), re.compile(r"^(FGT|FWF)(50G|51G|70G|71G|90G|91G)")),
]


class UnsupportedVersion(Exception):
    pass


def parse_version(text: str) -> Version | None:
    """Parse 'v7.2.8' / 'FortiGate-60F v8.0.3,build0253' -> (8, 0, 3)."""
    m = re.search(r"v(\d+)\.(\d+)\.(\d+)", text)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def check_supported(version: Version) -> None:
    if version < MIN_SUPPORTED:
        raise UnsupportedVersion(
            f"FortiOS {'.'.join(map(str, version))} is not supported "
            f"(minimum {'.'.join(map(str, MIN_SUPPORTED))}). "
            "Releases below 6.4 are end-of-life."
        )


def endpoint(key: str, version: Version | None) -> str:
    """Path for `key` on this version (newest known path if version unknown)."""
    entries = sorted(ENDPOINTS[key])
    if version is None:
        return entries[-1][1]
    usable = [path for min_ver, path in entries if min_ver <= version]
    return usable[-1] if usable else entries[0][1]


def has_ssl_vpn(version: Version | None, serial: str | None) -> bool:
    """False only when we are sure this model/version has no SSL VPN."""
    if version is None or not serial:
        return True
    return not any(version >= v and rx.match(serial) for v, rx in _NO_SSL_VPN)
