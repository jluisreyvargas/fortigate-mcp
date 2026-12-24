"""Prepare configuration changes. Nothing here can modify a FortiGate."""
from typing import Annotated, Any

from pydantic import Field

from .. import changes
from ..client import DeviceRegistry, FortiOSError
from ..compact import size
from .monitor import _opt


def register(mcp, registry: DeviceRegistry) -> None:
    config = registry.config
    names = sorted(config.devices)
    hint = f"One of: {', '.join(names)}." if len(names) > 1 else "Leave empty (single device)."
    Device = Annotated[str, Field(description=hint)]

    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": False})
    async def plan_config(
        cli: Annotated[str, Field(description=(
            "FortiOS CLI block: config / edit / set / next / end. Passwords and "
            "keys as placeholders, e.g. <VPN_PSK>."))],
        device: Device = "",
    ) -> dict[str, Any]:
        """Prepare a change and show what it would do. It does NOT apply it: the
        user reviews and applies it in a terminal with the returned command."""
        client = registry.get(_opt(device))
        try:
            plan = await changes.make_plan(client, config, cli)
        except changes.PlanError as e:
            raise FortiOSError(f"Plan rejected, nothing was changed. {e}") from e
        if not plan["ops"]:
            return {"result": "The FortiGate already has this configuration.",
                    "unchanged": len(plan["unchanged"])}
        out: dict[str, Any] = {
            "status": "NOT applied yet",
            "tell_user_to_run": f"fortigate-mcp-apply {plan['id']}",
            "warnings": plan["warnings"], "already_configured": len(plan["unchanged"]),
            "changes": [],
        }
        for n, op in enumerate(plan["ops"]):
            out["changes"].append(
                f"{op['action']} {changes.op_label(op)}: "
                + "; ".join(f"{k}={changes.show(v)}" for k, v in op["fields"].items()))
            if size(out) > config.max_response_chars - 100:
                out["changes"].pop()
                out["more_changes"] = len(plan["ops"]) - n
                break
        return out
