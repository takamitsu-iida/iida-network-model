#!/usr/bin/env python3
"""
Convert an iida-network-model YAML file to a Cisco pyATS testbed YAML file.

Usage:
  python tools/to_pyats_testbed.py examples/sample_topology_small.yaml
  python tools/to_pyats_testbed.py examples/sample_topology_small.yaml -o testbed.yaml
  python tools/to_pyats_testbed.py examples/sample_topology_small.yaml --username cisco --password cisco123

Management IP resolution order (per device):
  1. management.device-management[device-id].out-of-band.ip-address (when out-of-band.enabled = true)
  2. management.device-management[device-id].management-ip-address
  3. physical-layer.device.loopback (first IP, prefix stripped)
  4. physical-layer.device.interface[0].ip-address (first interface IP, prefix stripped)
  5. (no connection entry generated)

OS / platform are populated from vendor/model/os-version if present;
otherwise a default stub value is used and can be edited manually.
"""

from __future__ import annotations

import argparse
import ipaddress
import sys
from pathlib import Path
from typing import Any

import yaml


# ---------------------------------------------------------------------------
# Device-type → pyATS os default mapping
# (only a best-effort guess; edit the output for accurate values)
# ---------------------------------------------------------------------------
_DEVICE_TYPE_OS: dict[str, str] = {
    "router":        "iosxe",
    "switch":        "iosxe",
    "firewall":      "asa",
    "server":        "linux",
    "host":          "linux",
    "load-balancer": "linux",
}

_DEVICE_TYPE_PYATS: dict[str, str] = {
    "router":        "router",
    "switch":        "switch",
    "firewall":      "firewall",
    "server":        "server",
    "host":          "endpoint",
    "load-balancer": "load-balancer",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _list(obj: Any) -> list:
    return obj if isinstance(obj, list) else []


def _dict(obj: Any) -> dict:
    return obj if isinstance(obj, dict) else {}


def _strip_prefix(ip_prefix: str | None) -> str | None:
    """'10.0.0.1/32' → '10.0.0.1';  None → None."""
    if not ip_prefix:
        return None
    try:
        return str(ipaddress.ip_interface(ip_prefix).ip)
    except ValueError:
        return ip_prefix.split("/")[0]


def _interface_type(if_id: str) -> str:
    """Guess pyATS interface type from interface name."""
    name = if_id.lower()
    if name.startswith(("port-channel", "po", "lag", "ae")):
        return "aggregatedEthernet"
    if name.startswith(("loopback", "lo")):
        return "loopback"
    if name.startswith(("management", "mgmt")):
        return "management"
    if name.startswith(("serial", "se")):
        return "serial"
    return "ethernet"


# ---------------------------------------------------------------------------
# Core converter
# ---------------------------------------------------------------------------

def convert(data: dict, testbed_name: str, username: str, password: str) -> dict:
    nm = _dict(data.get("network-model"))
    phys = _dict(nm.get("physical-layer"))
    mgmt = _dict(nm.get("management"))

    # Build management-IP lookup: device-id → ip string
    mgmt_ip: dict[str, str] = {}
    for dm in _list(mgmt.get("device-management")):
        dev_id = dm.get("device-id")
        if not dev_id:
            continue
        oob = _dict(dm.get("out-of-band"))
        if oob.get("enabled") is True and oob.get("ip-address"):
            mgmt_ip[dev_id] = oob["ip-address"]
        elif dm.get("management-ip-address"):
            mgmt_ip[dev_id] = dm["management-ip-address"]

    # Build link-name lookup: (device-id, interface-id) → connection-id
    link_map: dict[tuple[str, str], str] = {}
    for conn in _list(phys.get("physical-connection")):
        conn_id = conn.get("connection-id", "")
        for ep in _list(conn.get("endpoint")):
            key = (ep.get("device-id", ""), ep.get("interface-id", ""))
            if key[0] and key[1]:
                link_map[key] = conn_id

    # -----------------------------------------------------------------------
    # Build testbed structure
    # -----------------------------------------------------------------------
    devices: dict[str, Any] = {}
    topology: dict[str, Any] = {}

    for dev in _list(phys.get("device")):
        dev_id: str = dev.get("device-id", "")
        if not dev_id:
            continue

        dev_type  = dev.get("device-type", "router")
        os_default = _DEVICE_TYPE_OS.get(dev_type, "iosxe")
        type_val   = _DEVICE_TYPE_PYATS.get(dev_type, dev_type)

        # ── Resolve management IP ──────────────────────────────────────────
        ip = mgmt_ip.get(dev_id)
        if not ip:
            ip = _strip_prefix(dev.get("loopback"))
        if not ip:
            ifaces = _list(dev.get("interface"))
            if ifaces:
                ip = _strip_prefix(ifaces[0].get("ip-address"))

        # ── Device entry ───────────────────────────────────────────────────
        dev_entry: dict[str, Any] = {
            "alias": dev_id,
            "type": type_val,
            "os": os_default,
            "credentials": {
                "default": {
                    "username": "%{testbed.credentials.default.username}",
                    "password": "%{testbed.credentials.default.password}",
                }
            },
        }

        # optional vendor / model / os-version
        if dev.get("vendor"):
            dev_entry["platform"] = dev.get("vendor")
        if dev.get("model"):
            dev_entry.setdefault("custom", {})["model"] = dev["model"]
        if dev.get("os-version"):
            dev_entry["version"] = dev["os-version"]

        # connection block (omit if no IP is available)
        if ip:
            dev_entry["connections"] = {
                "defaults": {"class": "unicon.Unicon"},
                "cli": {"protocol": "ssh", "ip": ip, "port": 22},
            }

        devices[dev_id] = dev_entry

        # ── Topology / interfaces ─────────────────────────────────────────
        topo_ifaces: dict[str, Any] = {}
        for iface in _list(dev.get("interface")):
            if_id = iface.get("interface-id", "")
            if not if_id:
                continue

            iface_entry: dict[str, Any] = {
                "alias": f"{dev_id}_{if_id}",
                "type": _interface_type(if_id),
            }

            ip_prefix = iface.get("ip-address")
            if ip_prefix and ip_prefix.lower() != "dhcp":
                try:
                    addr = ipaddress.ip_interface(ip_prefix)
                    if addr.version == 4:
                        iface_entry["ipv4"] = str(addr)
                    else:
                        iface_entry["ipv6"] = str(addr)
                except ValueError:
                    pass  # malformed address; skip

            link = link_map.get((dev_id, if_id))
            if link:
                iface_entry["link"] = link

            topo_ifaces[if_id] = iface_entry

        if topo_ifaces:
            topology[dev_id] = {"interfaces": topo_ifaces}

    return {
        "testbed": {
            "name": testbed_name,
            "credentials": {
                "default": {
                    "username": username,
                    "password": password,
                }
            },
        },
        "devices": devices,
        "topology": topology,
    }


# ---------------------------------------------------------------------------
# YAML dumper — keep string values unquoted where possible, but force quotes
# for pyATS credential references so they are not misinterpreted.
# ---------------------------------------------------------------------------

class _Dumper(yaml.Dumper):
    pass


def _str_representer(dumper: yaml.Dumper, data: str) -> yaml.ScalarNode:
    # Force double-quote for pyATS variable references
    if data.startswith("%{"):
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style='"')
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


_Dumper.add_representer(str, _str_representer)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Convert iida-network-model YAML to a pyATS testbed YAML file."
    )
    p.add_argument("input", metavar="INPUT_YAML", help="Source topology YAML file")
    p.add_argument(
        "-o", "--output",
        metavar="OUTPUT_YAML",
        help="Output testbed YAML path (default: <input-stem>_testbed.yaml)",
    )
    p.add_argument("--username", default="admin", help="Testbed default username (default: admin)")
    p.add_argument("--password", default="admin", help="Testbed default password (default: admin)")
    p.add_argument(
        "--name",
        metavar="TESTBED_NAME",
        help="Testbed name (default: input file stem)",
    )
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

    testbed_name = args.name or src.stem
    result = convert(data, testbed_name, args.username, args.password)

    dst_path = Path(args.output) if args.output else src.parent / f"{src.stem}_testbed.yaml"
    with dst_path.open("w", encoding="utf-8") as fh:
        yaml.dump(result, fh, Dumper=_Dumper, allow_unicode=True, sort_keys=False, default_flow_style=False)

    device_count = len(result.get("devices", {}))
    print(f"Generated: {dst_path}  ({device_count} devices)")


if __name__ == "__main__":
    main()
