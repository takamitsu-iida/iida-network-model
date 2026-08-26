#!/usr/bin/env python3
"""
Convert an iida-network-model YAML file to a Cisco Modeling Labs (CML) lab YAML file.

Usage:
  python tools/to_cml_lab.py examples/sample_topology_small.yaml
  python tools/to_cml_lab.py examples/sample_topology_small.yaml -o lab.yaml
  python tools/to_cml_lab.py examples/sample_topology_small.yaml --name my-lab

Node definition mapping (device-type → CML node_definition):
  router        → iosv
  switch        → iosvl2
  firewall      → asav
  server        → ubuntu
  host          → ubuntu
  load-balancer → ubuntu

Layout:
  Devices are grouped by zone and arranged left-to-right by semantic tier.
  Zone tier order: wan-edge, security, dmz, core, distribution, server, office, management.

Initial configuration:
  Managed devices (router/switch/firewall) receive a minimal IOS-style startup config
  with hostname, loopback IP, interface IP addresses, and SSH credentials.
  Linux-type nodes (server/host) receive a minimal cloud-init config.
"""

from __future__ import annotations

import argparse
import ipaddress
import sys
import time
from pathlib import Path
from typing import Any

import yaml


# ---------------------------------------------------------------------------
# Mappings
# ---------------------------------------------------------------------------

_NODE_DEF: dict[str, str] = {
    "router":        "iosv",
    "switch":        "iosvl2",
    "firewall":      "asav",
    "server":        "ubuntu",
    "host":          "ubuntu",
    "load-balancer": "ubuntu",
}

# Semantic ordering for zone columns (lower = further left)
_ZONE_TIER: dict[str, int] = {
    "wan-edge":     0,
    "security":     1,
    "dmz":          2,
    "core":         3,
    "distribution": 4,
    "server":       5,
    "office":       6,
    "management":   7,
}

_COL_STEP  = 250   # px between zone columns
_ROW_STEP  = 130   # px between devices within a zone
_X_START   = -300  # leftmost column x origin
_Y_START   = -200  # topmost row y origin

# IOS SSH / AAA boilerplate injected into every managed node config
_IOS_SSH_BOILERPLATE = """\
username cisco privilege 15 secret cisco
!
crypto key generate rsa modulus 2048
ip ssh version 2
!"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _list(obj: Any) -> list:
    return obj if isinstance(obj, list) else []


def _dict(obj: Any) -> dict:
    return obj if isinstance(obj, dict) else {}


def _ip_mask(prefix: str) -> tuple[str, str] | None:
    """'10.0.0.1/30' → ('10.0.0.1', '255.255.255.252')."""
    try:
        intf = ipaddress.ip_interface(prefix)
        return str(intf.ip), str(intf.netmask)
    except ValueError:
        return None


def _is_loopback_name(if_id: str) -> bool:
    return if_id.lower().startswith(("loopback", "lo"))


# ---------------------------------------------------------------------------
# Configuration generators
# ---------------------------------------------------------------------------

def _ios_config(dev: dict) -> str:
    """Generate a minimal Cisco IOS startup configuration."""
    dev_id   = dev.get("device-id", "device")
    dev_type = dev.get("device-type", "router")

    lines: list[str] = [
        f"hostname {dev_id}",
        "!",
        "no ip domain-lookup",
        "!",
        _IOS_SSH_BOILERPLATE,
    ]

    # Loopback0 (from device-level shorthand field)
    loopback_prefix = dev.get("loopback")
    if loopback_prefix:
        result = _ip_mask(loopback_prefix)
        if result:
            ip, mask = result
            lines += [
                "interface Loopback0",
                f" ip address {ip} {mask}",
                "!",
            ]

    # Physical interfaces
    for iface in _list(dev.get("interface")):
        if_id  = iface.get("interface-id", "")
        desc   = iface.get("description", "")
        ip_pfx = iface.get("ip-address", "")

        if _is_loopback_name(if_id):
            # Loopback in the interface list (not using device.loopback shorthand)
            lines.append(f"interface {if_id}")
            if desc:
                lines.append(f" description {desc}")
            if ip_pfx and ip_pfx.lower() != "dhcp":
                result = _ip_mask(ip_pfx)
                if result:
                    ip, mask = result
                    lines.append(f" ip address {ip} {mask}")
            lines.append("!")
            continue

        lines.append(f"interface {if_id}")
        if desc:
            lines.append(f" description {desc}")
        if ip_pfx and ip_pfx.lower() != "dhcp":
            try:
                addr = ipaddress.ip_interface(ip_pfx)
                if addr.version == 4:
                    result = _ip_mask(ip_pfx)
                    if result:
                        ip, mask = result
                        lines.append(f" ip address {ip} {mask}")
                else:
                    lines.append(f" ipv6 address {ip_pfx}")
            except ValueError:
                pass
        lines += [" no shutdown", "!"]

    if dev_type == "router":
        lines += ["ip routing", "!"]

    lines.append("end")
    return "\n".join(lines)


def _cloud_init_config(dev: dict) -> str:
    """Generate a minimal cloud-init configuration for Ubuntu/Linux nodes."""
    dev_id = dev.get("device-id", "host")
    lines  = [
        "#cloud-config",
        f"hostname: {dev_id}",
        "manage_etc_hosts: True",
        "system_info:",
        "  default_user:",
        "    name: cisco",
        "password: cisco",
        "chpasswd: { expire: False }",
        "ssh_pwauth: True",
    ]
    return "\n".join(lines)


def _make_config(dev: dict) -> str:
    dev_type = dev.get("device-type", "router")
    if dev_type in ("server", "host", "load-balancer"):
        return _cloud_init_config(dev)
    return _ios_config(dev)


# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------

def _calc_positions(devices: list[dict]) -> dict[str, tuple[int, int]]:
    """Map device-id → (x, y) pixel coordinate using zone-based column layout."""
    zone_order: dict[str, list[str]] = {}
    for dev in devices:
        zone = dev.get("zone", "_unknown")
        zone_order.setdefault(zone, []).append(dev["device-id"])

    sorted_zones = sorted(
        zone_order.keys(),
        key=lambda z: (_ZONE_TIER.get(z, 99), z),
    )

    positions: dict[str, tuple[int, int]] = {}
    for col_idx, zone in enumerate(sorted_zones):
        x = _X_START + col_idx * _COL_STEP
        for row_idx, dev_id in enumerate(zone_order[zone]):
            y = _Y_START + row_idx * _ROW_STEP
            positions[dev_id] = (x, y)

    return positions


# ---------------------------------------------------------------------------
# Core converter
# ---------------------------------------------------------------------------

def convert(data: dict, lab_name: str) -> dict:
    nm   = _dict(data.get("network-model"))
    phys = _dict(nm.get("physical-layer"))

    devices     = _list(phys.get("device"))
    connections = _list(phys.get("physical-connection"))

    # ── Assign stable node IDs (n0, n1, …) ───────────────────────────────
    node_id_map: dict[str, str] = {}
    for idx, dev in enumerate(devices):
        dev_id = dev.get("device-id", "")
        if dev_id:
            node_id_map[dev_id] = f"n{idx}"

    positions = _calc_positions(devices)

    # ── Build per-device interface tables ─────────────────────────────────
    # Maps (device-id, interface-id) → CML interface id ("i<n>")
    cml_iface_id: dict[tuple[str, str], str] = {}
    # Maps device-id → list of CML interface dicts
    node_ifaces: dict[str, list[dict]] = {}

    for dev in devices:
        dev_id = dev.get("device-id", "")
        if not dev_id:
            continue

        ifaces: list[dict] = []
        slot = 0

        for iface in _list(dev.get("interface")):
            if_id = iface.get("interface-id", "")
            if not if_id:
                continue

            # Loopback interfaces are configured in the config string; they
            # cannot be used as link endpoints so we skip them in the CML
            # interfaces section.
            if _is_loopback_name(if_id):
                continue

            cml_if = f"i{slot}"
            cml_iface_id[(dev_id, if_id)] = cml_if
            ifaces.append({
                "id":    cml_if,
                "label": if_id,
                "slot":  slot,
                "type":  "physical",
            })
            slot += 1

        node_ifaces[dev_id] = ifaces

    # ── Build nodes ────────────────────────────────────────────────────────
    nodes: list[dict] = []
    for dev in devices:
        dev_id   = dev.get("device-id", "")
        dev_type = dev.get("device-type", "router")
        node_def = _NODE_DEF.get(dev_type, "iosv")
        x, y     = positions.get(dev_id, (0, 0))
        config   = _make_config(dev)

        nodes.append({
            "id":              node_id_map[dev_id],
            "label":           dev_id,
            "node_definition": node_def,
            "x":               x,
            "y":               y,
            "configuration":   config,
            "interfaces":      node_ifaces.get(dev_id, []),
        })

    # ── Build links ────────────────────────────────────────────────────────
    links: list[dict] = []
    link_idx = 0
    for conn in connections:
        eps = _list(conn.get("endpoint"))
        if len(eps) < 2:
            continue

        ep1, ep2 = eps[0], eps[1]
        dev1, if1 = ep1.get("device-id", ""), ep1.get("interface-id", "")
        dev2, if2 = ep2.get("device-id", ""), ep2.get("interface-id", "")

        n1 = node_id_map.get(dev1)
        n2 = node_id_map.get(dev2)
        i1 = cml_iface_id.get((dev1, if1))
        i2 = cml_iface_id.get((dev2, if2))

        if not all([n1, n2, i1, i2]):
            # One endpoint uses a loopback or unknown interface; skip.
            continue

        conn_id = conn.get("connection-id", f"l{link_idx}")
        links.append({
            "id": f"l{link_idx}",
            "n1": n1,
            "i1": i1,
            "n2": n2,
            "i2": i2,
            "label": conn_id,
        })
        link_idx += 1

    return {
        "lab": {
            "title":       lab_name,
            "description": f"Generated from iida-network-model: {lab_name}",
            "notes":       "",
            "timestamp":   0,
            "version":     "0.1.0",
        },
        "nodes": nodes,
        "links": links,
    }


# ---------------------------------------------------------------------------
# YAML dumper: literal block scalars for multi-line strings
# ---------------------------------------------------------------------------

class _Dumper(yaml.Dumper):
    pass


def _str_representer(dumper: yaml.Dumper, data: str) -> yaml.ScalarNode:
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


_Dumper.add_representer(str, _str_representer)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Convert iida-network-model YAML to a Cisco Modeling Labs (CML) lab YAML file."
    )
    p.add_argument("input",  metavar="INPUT_YAML",  help="Source topology YAML file")
    p.add_argument("-o", "--output", metavar="OUTPUT_YAML",
                   help="Output CML lab YAML path (default: <input-stem>_cml.yaml)")
    p.add_argument("--name", metavar="LAB_NAME",
                   help="Lab title (default: input file stem)")
    return p


def main() -> None:
    args = _build_parser().parse_args()

    src = Path(args.input)
    if not src.exists():
        print(f"ERROR: {src} not found", file=sys.stderr)
        sys.exit(1)

    with src.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)

    if not isinstance(data, dict) or "network-model" not in data:
        print("ERROR: input does not contain a top-level 'network-model' key", file=sys.stderr)
        sys.exit(1)

    lab_name = args.name or src.stem
    result   = convert(data, lab_name)

    dst = Path(args.output) if args.output else src.parent / f"{src.stem}_cml.yaml"
    with dst.open("w", encoding="utf-8") as fh:
        yaml.dump(
            result, fh,
            Dumper=_Dumper,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        )

    node_count = len(result.get("nodes", []))
    link_count = len(result.get("links", []))
    print(f"Generated: {dst}  ({node_count} nodes, {link_count} links)")


if __name__ == "__main__":
    main()
