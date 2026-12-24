"""Turn a FortiOS CLI block into a list of changes for the REST API.

Only a short list of tables is accepted, and only `set`. Anything else is an
error with its line number: nothing is ever skipped silently.
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from typing import Any


class CLIError(Exception):
    pass


@dataclass(frozen=True)
class Table:
    path: str
    key: str = "name"
    lists: frozenset[str] = frozenset()     # REST wants [{"name": x}, ...]
    ints: frozenset[str] = frozenset()
    unordered: frozenset[str] = frozenset()  # word lists where order is irrelevant
    secrets: frozenset[str] = frozenset()
    children: dict[str, "Table"] = field(default_factory=dict)  # sub-tables, with `edit`
    objects: dict[str, "Table"] = field(default_factory=dict)   # single sub-blocks


def _t(path: str, key: str = "name", *, lists="", ints="", unordered="", secrets="", children=None,
       objects=None):
    f = lambda s: frozenset(s.split())  # noqa: E731
    return Table(path, key, f(lists), f(ints), f(unordered), f(secrets), children or {},
                 objects or {})


TABLES: dict[str, Table] = {
    "firewall address": _t("firewall/address"),
    "firewall addrgrp": _t("firewall/addrgrp", lists="member exclude-member"),
    "firewall service custom": _t("firewall.service/custom"),
    "firewall service group": _t("firewall.service/group", lists="member"),
    "firewall policy": _t(
        "firewall/policy", "policyid",
        lists="srcintf dstintf srcaddr dstaddr service groups users poolname",
        ints="tcp-mss-sender tcp-mss-receiver",
    ),
    "system interface": _t(
        "system/interface", ints="vlanid mtu", unordered="allowaccess",
    ),
    "system dhcp server": _t(
        "system.dhcp/server", "id", ints="lease-time",
        children={"ip-range": _t("ip-range", "id")},
    ),
    "router static": _t("router/static", "seq-num", ints="distance priority weight"),
    "vpn ipsec phase1-interface": _t(
        "vpn.ipsec/phase1-interface", lists="certificate", ints="keylife", secrets="psksecret",
    ),
    "vpn ipsec phase2-interface": _t("vpn.ipsec/phase2-interface", ints="keylifeseconds"),
    "webfilter urlfilter": _t(
        "webfilter/urlfilter", "id", children={"entries": _t("entries", "id")}),
    "webfilter profile": _t("webfilter/profile", objects={
        "web": _t("web", ints="urlfilter-table"),
        "ftgd-wf": _t("ftgd-wf", unordered="options"),
    }),
    "dnsfilter domain-filter": _t(
        "dnsfilter/domain-filter", "id", children={"entries": _t("entries", "id")}),
    "dnsfilter profile": _t("dnsfilter/profile", objects={
        "domain-filter": _t("domain-filter", ints="domain-filter-table"),
        "ftgd-dns": _t("ftgd-dns", unordered="options"),
    }),
    "user local": _t("user/local", secrets="passwd"),
    "user group": _t("user/group", lists="member"),
    "user peer": _t("user/peer", secrets="passwd"),
}
BY_PATH = {t.path: t for t in TABLES.values()}
INT_KEYS = {"policyid", "id", "seq-num"}

PLACEHOLDER = re.compile(r"<[^<>]+>")


@dataclass
class Change:
    path: str
    key: str                  # name of the key field
    id: str | int | None      # None = let FortiOS choose (`edit 0`)
    fields: dict[str, Any]
    line: int = 0

    @property
    def label(self) -> str:
        return f"{self.path} '{self.id if self.id is not None else self.fields.get('name', 'new')}'"


def _words(line: str, n: int) -> list[str]:
    lexer = shlex.shlex(line, posix=True, punctuation_chars=False)
    lexer.whitespace_split = True
    lexer.commenters = ""
    lexer.quotes = '"'       # an apostrophe is an ordinary character in FortiOS
    try:
        words = list(lexer)
    except ValueError as e:
        raise CLIError(f"line {n}: {e}") from e
    return words


def _strip_comment(line: str) -> str:
    """Drop `# ...` outside quotes, at the start of the line or after a space."""
    quoted = False
    for i, c in enumerate(line):
        if c == '"' and (i == 0 or line[i - 1] != "\\"):
            quoted = not quoted
        elif c == "#" and not quoted and (i == 0 or line[i - 1].isspace()):
            return line[:i]
    return line


def _value(table: Table, name: str, words: list[str], n: int) -> Any:
    if name not in table.secrets and re.search(r"passw|secret", name):
        raise CLIError(f"line {n}: '{name}' is a secret this tool does not handle; use the console")
    if name in table.secrets and not (len(words) == 1 and PLACEHOLDER.fullmatch(words[0])):
        raise CLIError(
            f"line {n}: do not write secrets here. Use a placeholder such as "
            f"'set {name} <{name.upper()}>'; its value is asked in the terminal when applying."
        )
    if name not in table.secrets and any(PLACEHOLDER.fullmatch(w) for w in words):
        raise CLIError(f"line {n}: replace {' '.join(words)} with a real value")
    if name in table.lists:
        return [{"name": w} for w in words]
    text = " ".join(words)
    if name in table.ints:
        if not re.fullmatch(r"\d+", text):
            raise CLIError(f"line {n}: '{name}' must be a number, not '{text}'")
        return int(text)
    return text


def parse(text: str) -> list[Change]:
    changes: list[Change] = []
    table: Table | None = None
    change: Change | None = None
    child: Table | None = None
    child_name = ""
    row: dict[str, Any] | None = None

    for n, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw).strip()
        if not line:
            continue
        verb, *args = _words(line, n)

        if verb == "config":
            name = " ".join(args)
            if change is not None and table is not None:
                if child is not None or name not in {**table.children, **table.objects}:
                    raise CLIError(f"line {n}: 'config {name}' is not supported here")
                child_name = name
                if name in table.objects:
                    child, row = table.objects[name], {}
                else:
                    child = table.children[name]
                    change.fields[name] = []
            elif table is None:
                if name not in TABLES:
                    raise CLIError(
                        f"line {n}: 'config {name}' cannot be changed from here; do it in the "
                        f"FortiGate console. Supported: {', '.join(TABLES)}"
                    )
                table = TABLES[name]
            else:
                raise CLIError(f"line {n}: missing 'end' before 'config {name}'")
        elif table is None:
            raise CLIError(f"line {n}: '{line}' is outside a 'config' block")
        elif child_name in table.objects and verb in ("edit", "next"):
            raise CLIError(f"line {n}: '{verb}' is not used inside 'config {child_name}'")
        elif verb == "edit" and len(args) == 1:
            target = child or table
            if (row if child else change) is not None:
                raise CLIError(f"line {n}: missing 'next' before 'edit'")
            key: str | int | None = args[0]
            if target.key in INT_KEYS:
                if not args[0].isdigit():
                    raise CLIError(f"line {n}: 'edit' needs a number here")
                key = int(args[0]) or None
            elif re.search(r"[<>()#\"']", args[0]) or not args[0]:
                raise CLIError(f"line {n}: invalid name '{args[0]}'")
            if child:
                if key is None:
                    raise CLIError(f"line {n}: use a number other than 0")
                row = {target.key: key}
            else:
                change = Change(table.path, table.key, key, {}, n)
        elif verb == "set" and len(args) >= 2:
            if child:
                if row is None:
                    raise CLIError(f"line {n}: 'set' outside 'edit'")
                row[args[0]] = _value(child, args[0], args[1:], n)
            else:
                if change is None:
                    raise CLIError(f"line {n}: 'set' outside 'edit'")
                change.fields[args[0]] = _value(table, args[0], args[1:], n)
        elif verb == "next" and not args:
            if child:
                if row is None:
                    raise CLIError(f"line {n}: 'next' without 'edit'")
                change.fields[child_name].append(row)
                row = None
            else:
                if change is None:
                    raise CLIError(f"line {n}: 'next' without 'edit'")
                changes.append(change)
                change = None
        elif verb == "end" and not args:
            if child:
                if child_name in table.objects:
                    change.fields[child_name] = row
                    row = None
                elif row is not None:  # FortiOS also accepts 'end' without 'next'
                    change.fields[child_name].append(row)
                    row = None
                child, child_name = None, ""
            else:
                if change is not None:
                    changes.append(change)
                    change = None
                table = None
        else:
            raise CLIError(
                f"line {n}: '{verb}' is not supported; only config, edit, set, next and end"
            )
    if table is not None:
        raise CLIError("the block is not closed: missing 'end'")
    if not changes:
        raise CLIError("no changes found")
    for c in changes:
        if not c.fields:
            raise CLIError(f"line {c.line}: {c.label} has nothing to set")
        if c.id is None and (c.path != "firewall/policy" or not c.fields.get("name")):
            raise CLIError(f"line {c.line}: 'edit 0' is only for policies, and needs 'set name'")
    return changes
