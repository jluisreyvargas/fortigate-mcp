"""Comando de terminal para revisar, aplicar y deshacer cambios.

Es el único camino que escribe en el FortiGate, y siempre lo confirma una
persona. Usa un token distinto del que tiene el servidor MCP.
"""
from __future__ import annotations

import argparse
import asyncio
import dataclasses
import getpass
import re
import sys
import time
from pathlib import Path

import yaml

from . import changes
from .client import FortiGateClient, FortiOSError
from .config import Config, ConfigError, default_config_path, load_config
from .files import write_private


def tokens_path(config: Config) -> Path:
    return (config.path or default_config_path()).parent / "write-tokens.yaml"


def load_tokens(config: Config) -> dict[str, str]:
    path = tokens_path(config)
    return (yaml.safe_load(path.read_text(encoding="utf-8")) or {}) if path.is_file() else {}


def printable(text: object) -> str:
    """Quita caracteres de control: un nombre no debe poder alterar la pantalla."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "?", str(text))


def device_config(config: Config, name: str):
    if name not in config.devices:
        sys.exit(f"No conozco el firewall '{name}'. Opciones: {', '.join(config.devices) or 'ninguno'}")
    return config.devices[name]


def write_client(config: Config, name: str) -> FortiGateClient:
    token = load_tokens(config).get(name)
    if not token:
        sys.exit(
            f"Falta el token de escritura de '{name}'. Créalo en la GUI y guárdalo con:\n"
            f"  fortigate-mcp-apply --set-token {name}")
    return FortiGateClient(
        dataclasses.replace(device_config(config, name), token=str(token)), read_only=False)


def print_plan(plan: dict) -> None:
    print(f"\nPlan {plan['id']} para {plan['device']} ({plan['serial']}) · {plan['status']}")
    print(time.strftime("Creado el %d/%m/%Y a las %H:%M", time.localtime(plan["created"])))
    for op in plan["ops"]:
        new = op["action"] == "create"
        print(f"\n  {'+ CREAR' if new else '~ CAMBIAR'} {printable(changes.op_label(op))}")
        for k, v in op["fields"].items():
            after = printable(changes.show(v))
            if new or op["before"] is None or k not in op["before"]:
                print(f"      {k}: {after}")
            else:
                print(f"      {k}: {printable(changes.show(op['before'][k]))}  ->  {after}")
    if plan["unchanged"]:
        print(f"\n  Ya configurados, no se tocan: {len(plan['unchanged'])}")
    for w in plan["warnings"]:
        print(f"\n  AVISO: {printable(w)}")


async def set_token(config: Config, name: str) -> None:
    device = device_config(config, name)
    token = getpass.getpass(f"Token de ESCRITURA de {name} (no se verá al pegarlo): ").strip()
    if not token:
        sys.exit("No has escrito nada. No se ha guardado.")
    if token == device.token:
        sys.exit("Ese es el token de lectura. Crea otro usuario de API para escribir.")
    client = FortiGateClient(dataclasses.replace(device, token=token))
    try:
        await client.identify()
    finally:
        await client.aclose()
    tokens = load_tokens(config)
    tokens[name] = token
    write_private(tokens_path(config), yaml.safe_dump(tokens))
    print(f"OK: {client.serial} acepta el token. Guardado en {tokens_path(config)}")


async def plan_file(config: Config, name: str, path: Path) -> dict | None:
    client = FortiGateClient(device_config(config, name))
    try:
        plan = await changes.make_plan(client, config, path.read_text(encoding="utf-8"))
    finally:
        await client.aclose()
    if not plan["ops"]:
        print(f"{name} ya tiene esta configuración. No hay nada que aplicar.")
        return None
    return plan


async def undo(config: Config, plan: dict) -> None:
    client = write_client(config, plan["device"])
    try:
        problems = await changes.undo_plan(
            client, config, plan, lambda t: print(f"  deshecho: {printable(t)}"))
    finally:
        await client.aclose()
    if problems:
        print("\nNo se ha podido deshacer todo:")
        for p in problems:
            print(f"  - {printable(p)}")
        sys.exit(1)
    print("\nTodo deshecho.")


async def apply(config: Config, plan: dict) -> None:
    if plan["status"] != "pending":
        sys.exit(f"\nEste plan ya está en estado '{plan['status']}'.")
    client = write_client(config, plan["device"])
    print("\nAntes de seguir, descarga una copia de la configuración desde la GUI.")
    if input(f"Escribe {plan['device']} para aplicar estos {len(plan['ops'])} cambios: ").strip() \
            != plan["device"]:
        await client.aclose()
        sys.exit("Cancelado. No se ha cambiado nada.")
    values = {}
    for name in changes.placeholders(plan):
        first = getpass.getpass(f"Valor de {name}: ")
        if not first or first != getpass.getpass(f"Repite {name}: "):
            await client.aclose()
            sys.exit("Vacío o no coincide. No se ha cambiado nada.")
        values[name] = first
    print()
    try:
        await changes.apply_plan(
            client, config, plan, values, lambda t: print(f"  OK  {printable(t)}"))
    except (FortiOSError, changes.PlanError) as e:
        message = str(e)
        for secret in values.values():
            message = message.replace(secret, "****")
        print(f"\nERROR: {printable(message)}")
        if not plan["done"]:
            sys.exit("No se ha cambiado nada.")
        if input("¿Deshago lo que ya se había aplicado? [S/n]: ").strip().lower() in ("", "s", "si", "sí", "y"):
            await undo(config, plan)
        else:
            print(f"Puedes deshacerlo más tarde: fortigate-mcp-apply --undo {plan['id']}")
        sys.exit(1)
    finally:
        await client.aclose()
    print(f"\nAplicado y comprobado. Para deshacerlo: fortigate-mcp-apply --undo {plan['id']}")


async def run(args: argparse.Namespace, config: Config) -> None:
    if args.set_token:
        await set_token(config, args.set_token)
        return
    if args.list:
        for f in sorted(changes.plans_dir(config).glob("*.json"), key=lambda p: p.stat().st_mtime):
            p = changes.load_plan(config, f.stem)
            print(f"{p['id']}  {p['device']}  {p['status']}  {len(p['ops'])} cambios")
        return
    if args.undo:
        plan = changes.load_plan(config, args.undo)
        print_plan(plan)
        if input(f"\nEscribe {plan['device']} para DESHACER este plan: ").strip() != plan["device"]:
            sys.exit("Cancelado. No se ha cambiado nada.")
        await undo(config, plan)
        return
    if args.file:
        plan = await plan_file(config, args.device, args.file)
        if plan is None:
            return
    else:
        plan = changes.load_plan(config, args.plan)
    print_plan(plan)
    if args.show:
        return
    await apply(config, plan)


def main() -> None:
    ap = argparse.ArgumentParser(
        prog="fortigate-mcp-apply",
        description="Revisa y aplica cambios de configuración en un FortiGate.")
    what = ap.add_mutually_exclusive_group(required=True)
    what.add_argument("plan", nargs="?", help="identificador del plan que ha preparado el modelo")
    what.add_argument("--file", type=Path, help="archivo con un bloque CLI, sin pasar por el modelo")
    what.add_argument("--undo", metavar="PLAN", help="deshace un plan aplicado")
    what.add_argument("--list", action="store_true", help="lista los planes")
    what.add_argument("--set-token", metavar="FIREWALL", help="guarda el token de escritura")
    ap.add_argument("--device", help="firewall de destino (con --file)")
    ap.add_argument("--show", action="store_true", help="solo muestra el plan")
    args = ap.parse_args()
    if args.file and not args.device:
        ap.error("--file necesita --device")
    try:
        asyncio.run(run(args, load_config()))
    except (ConfigError, FortiOSError, changes.PlanError, OSError) as e:
        sys.exit(f"ERROR: {printable(e)}")


if __name__ == "__main__":
    main()
