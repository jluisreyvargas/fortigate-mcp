"""FortiOS REST API client + device registry."""
from __future__ import annotations

import httpx
from fastmcp.exceptions import ToolError

from .config import Config, DeviceConfig
from . import quirks
from .tls import build_verify


class FortiOSError(ToolError):
    """Error from the FortiGate, with the message made human-readable.

    As a ToolError it reaches the model as is, without a traceback in the logs.
    """

    # True when the request may have been carried out although it failed.
    uncertain = False


def _lost(message: str) -> FortiOSError:
    error = FortiOSError(message)
    error.uncertain = True
    return error


class EndpointNotFound(FortiOSError):
    """The endpoint does not exist on this FortiOS version/model."""


class FortiGateClient:
    def __init__(self, cfg: DeviceConfig, read_only: bool = True):
        self.cfg = cfg
        self.read_only = read_only
        self.version: quirks.Version | None = None
        self.build: int | None = None
        self.serial: str | None = None
        try:
            verify = build_verify(cfg.verify_ssl, cfg.ca_cert, cfg.pinned_cert)
        except OSError as e:  # includes ssl.SSLError
            raise FortiOSError(
                f"Cannot load the certificate file for device '{cfg.name}': {e}"
            ) from e
        self._http = httpx.AsyncClient(
            base_url=f"https://{cfg.host}:{cfg.port}/api/v2/",
            headers={
                "Authorization": f"Bearer {cfg.token}",
                "Accept": "application/json",
            },
            verify=verify,
            timeout=30.0,
        )

    async def aclose(self) -> None:
        await self._http.aclose()

    # ------------------------------------------------------------------
    async def request(
        self,
        method: str,
        path: str,
        params: dict | None = None,
        json: dict | None = None,
        vdom: str | None = None,
    ) -> dict:
        if method.upper() != "GET" and self.read_only:
            raise FortiOSError(
                "Blocked: this server is in read-only mode (read_only: true)."
            )

        params = {k: v for k, v in (params or {}).items() if v is not None}
        vdom = vdom or self.cfg.vdom
        if vdom:
            params["vdom"] = vdom

        try:
            resp = await self._http.request(method, path, params=params, json=json)
        except httpx.ConnectError as e:
            raise FortiOSError(
                f"Cannot connect to {self.cfg.host}:{self.cfg.port}. Check "
                "host/port, HTTPS admin access and, if the error mentions a "
                f"certificate, pinned_cert/ca_cert in the config ({e})"
            ) from e
        except httpx.TimeoutException as e:
            raise _lost(f"Timeout connecting to {self.cfg.host}:{self.cfg.port}") from e

        except httpx.TransportError as e:
            raise _lost(
                f"Connection to {self.cfg.host}:{self.cfg.port} failed ({e})"
            ) from e

        if resp.status_code == 401:
            raise FortiOSError(
                "401 Unauthorized: the API token is wrong/expired, or this "
                "machine's IP is not in the api-user's trusthost list."
            )
        if resp.status_code == 403:
            raise FortiOSError(
                "403 Forbidden: the api-user's access profile lacks "
                f"permission for '{path}'."
            )
        if resp.status_code == 404:
            raise EndpointNotFound(
                f"404: endpoint '{path}' not found — it may not exist on this "
                "FortiOS version, or the vdom name is wrong."
            )
        if resp.status_code >= 400:
            raise FortiOSError(f"HTTP {resp.status_code} from '{path}': {resp.text[:500]}")

        try:
            data = resp.json()
        except ValueError as e:
            raise FortiOSError(
                f"'{path}' did not return JSON. Is port {self.cfg.port} the "
                "HTTPS admin port?"
            ) from e

        # Every FortiOS answer carries version/build/serial. Refresh them each
        # time: the firewall may be upgraded while this server is running.
        if isinstance(data, dict) and data.get("version"):
            ver = quirks.parse_version(str(data["version"]))
            if ver:
                try:
                    quirks.check_supported(ver)
                except quirks.UnsupportedVersion as e:
                    raise FortiOSError(str(e)) from e
                self.version = ver
                self.build = data.get("build") or self.build
                self.serial = data.get("serial") or self.serial

        return data

    # ------------------------------------------------------------------
    async def monitor(self, path: str, vdom: str | None = None, **params):
        data = await self.request("GET", f"monitor/{path}", params=params, vdom=vdom)
        return data.get("results", data) if isinstance(data, dict) else data

    async def cmdb_get(self, path: str, vdom: str | None = None, **params):
        data = await self.request("GET", f"cmdb/{path}", params=params, vdom=vdom)
        return data.get("results", data) if isinstance(data, dict) else data

    async def identify(self) -> None:
        """Make sure version and serial are known."""
        if self.version is None:
            await self.request("GET", "monitor/system/status")


class DeviceRegistry:
    """Creates and caches one client per device defined in the config."""

    def __init__(self, config: Config):
        self.config = config
        self._clients: dict[str, FortiGateClient] = {}

    def get(self, name: str | None = None) -> FortiGateClient:
        devices = self.config.devices
        if not devices:
            raise FortiOSError(
                "No devices configured. Run 'fortigate-mcp-bootstrap' for "
                "initial setup, or copy config.example.yaml to config.yaml."
            )
        if name is None:
            if len(devices) == 1:
                name = next(iter(devices))
            else:
                raise FortiOSError(
                    "More than one device is configured: pass the 'device' "
                    f"parameter. Options: {', '.join(sorted(devices))}"
                )
        if name not in devices:
            raise FortiOSError(
                f"Device '{name}' is not in the config. "
                f"Options: {', '.join(sorted(devices))}"
            )
        if name not in self._clients:
            self._clients[name] = FortiGateClient(
                devices[name], read_only=self.config.read_only
            )
        return self._clients[name]
