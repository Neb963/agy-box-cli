"""Per-box kernel gate. No ordinary external traffic before trusted verification."""

from dataclasses import replace
import hashlib
import ipaddress as ip
import json

from .config import ConfigError, positive_id
from .native import Tool
from .state import StateError

TABLE = "agy_box_gate"
MODES = ("offline", "probe", "online")


def policy(record, mode, uid=0, addresses=(), *, replace_table=False):
    if mode not in MODES:
        raise ConfigError("Invalid network gate mode")
    if mode == "probe":
        positive_id(uid)
        upstreams = tuple(str(ip.IPv4Address(x)) for x in addresses)
        if not upstreams or any(not ip.IPv4Address(x).is_global for x in upstreams):
            raise ConfigError("Invalid probe DNS upstreams")
    elif uid or addresses:
        raise ConfigError("Unexpected trusted probe exception")
    link = record.link
    lines = [f"delete table inet {TABLE}"] if replace_table else []
    lines += [f"table inet {TABLE} {{",
              " chain input { type filter hook input priority filter; policy drop;",
              '  iifname "lo" meta l4proto { tcp, udp } accept']
    if mode != "offline":
        lines += [f'  iifname "{link.peer}" ip daddr {link.client} meta l4proto tcp '
                  'ct direction reply ct state established accept']
    lines += [" }", " chain forward { type filter hook forward priority filter; policy drop; }",
              " chain output { type filter hook output priority filter; policy drop;",
              ]
    if mode == "probe":
        lines += [f'  oifname "lo" meta l4proto {{ tcp, udp }} th dport 53 meta skuid != {uid} drop']
    lines += ['  oifname "lo" meta l4proto { tcp, udp } accept']
    prefix = f'  oifname "{link.peer}" ip saddr {link.client} '
    if mode == "probe":
        lines += [prefix + f'meta skuid {uid} ip daddr {{ ' + ", ".join(upstreams) +
                  " } tcp dport 853 ct direction original ct state { new, established } accept",
                  prefix + f'meta skuid {uid} tcp dport 443 '
                  'ct direction original ct state { new, established } accept']
    elif mode == "online":
        lines += [prefix + 'meta l4proto tcp ct direction original ct state { new, established } accept']
    lines += [" }", "}"]
    return ("\n".join(lines) + "\n").encode("ascii")


def _native(record, *args, data=None):
    from .gateway import _ns, _owned_namespace

    _owned_namespace(record.link.namespace, record)
    return _ns(record.link.namespace, Tool.NFT, *args, input_data=data)


def _digest(record):
    result = json.loads(_native(record, "-j", "list", "table", "inet", TABLE))
    entries = result["nftables"]
    if not any(item.get("table", {}).get("name") == TABLE for item in entries):
        raise StateError("Missing box network gate")
    # No volatile counters in this ruleset. Ignore nft CLI metainfo only.
    canonical = json.dumps([item for item in entries if "metainfo" not in item],
                           sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def verify(record):
    from .gateway import _links, _owned_link, _owned_namespace

    link = record.link
    _owned_namespace(link.namespace, record)
    if set(_links(link.namespace)) != {"lo", link.peer} or not _owned_link(
            link.namespace, link.peer, record.alias):
        raise StateError("Box namespace links do not match owned network")
    if not record.gate_digest or _digest(record) != record.gate_digest:
        raise StateError("Box network gate differs from enforced policy")
    return record


def set_mode(record, mode, uid=0, addresses=(), *, initialize=False, recover=False):
    """Call under global lock. Recover can only install a restrictive offline gate."""
    from .gateway import _write, _links, _owned_link

    if recover and mode != "offline":
        raise StateError("Gate recovery may only deny external traffic")
    if initialize or recover:
        if set(_links(record.link.namespace)) != {"lo", record.link.peer} or not _owned_link(
                record.link.namespace, record.link.peer, record.alias):
            raise StateError("Cannot establish a gate on unexpected interfaces")
        tables = json.loads(_native(record, "-j", "list", "tables"))["nftables"]
        exists = any(item.get("table", {}).get("family") == "inet" and
                     item.get("table", {}).get("name") == TABLE for item in tables)
        if initialize and exists:
            raise StateError("Unexpected gate table in new namespace")
    else:
        verify(record)
        exists = True
    _native(record, "-f", "-", data=policy(record, mode, uid, addresses, replace_table=exists))
    updated = replace(record, gate_mode=mode, gate_digest=_digest(record))
    _write(updated.filename, updated)
    return updated
