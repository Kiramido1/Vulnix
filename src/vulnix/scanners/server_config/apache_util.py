"""Helpers shared by the Apache rule modules: virtual host facts, access control, on/off values."""

from __future__ import annotations

from vulnix.scanners.server_config.apache_parser import ApacheNode, ApacheTree

DOCS = "https://httpd.apache.org/docs/2.4/mod/"


def is_on(node: ApacheNode) -> bool:
    return bool(node.args) and node.args[0].lower() == "on"


def vhosts(tree: ApacheTree) -> list[ApacheNode]:
    return tree.find_sections("VirtualHost")


def vhost_ports(vhost: ApacheNode) -> set[int]:
    ports: set[int] = set()
    for arg in vhost.args:
        tail = arg.rsplit(":", 1)[-1]
        if ":" in arg and tail.isdigit():
            ports.add(int(tail))
    return ports


def in_scope(node: ApacheNode, name: str) -> list[ApacheNode]:
    """Plain directives ``name`` anywhere inside ``node`` (all nested sections included)."""
    low = name.lower()
    return [n for n in node.walk() if not n.is_section and n.lname == low]


def vhost_ssl(vhost: ApacheNode) -> bool:
    return any(is_on(d) for d in in_scope(vhost, "SSLEngine"))


def vhost_names(vhost: ApacheNode) -> set[str]:
    names: set[str] = set()
    for d in in_scope(vhost, "ServerName") + in_scope(vhost, "ServerAlias"):
        for arg in d.args:
            host = arg.split("://", 1)[-1]
            if host.rsplit(":", 1)[-1].isdigit():
                host = host.rsplit(":", 1)[0]
            names.add(host.lower())
    return names


def access(section: ApacheNode) -> tuple[bool, bool]:
    """(restricted, granted_to_all) according to Require / legacy Allow-Deny lines inside ``section``."""
    restricted = granted = False
    for node in section.walk():
        if node.is_section:
            continue
        args = [a.lower() for a in node.args]
        if node.lname == "require":
            if args == ["all", "granted"]:
                granted = True
            else:
                restricted = True
        elif node.lname == "deny" and args[:1] == ["from"]:
            restricted = True
        elif node.lname == "allow" and args == ["from", "all"]:
            granted = True
        elif node.lname in ("authtype", "authname"):
            pass  # authentication only counts together with a Require line, handled above
    return restricted, granted and not restricted


def conditional_note(node: ApacheNode) -> str:
    cond = node.conditions
    return f" The directive sits inside a conditional section ({'; '.join(cond)}), assumed active." if cond else ""
