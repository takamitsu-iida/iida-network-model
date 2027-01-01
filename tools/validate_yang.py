#!/usr/bin/env python3
"""
Validate YAML topology files against iida-network-model YANG schema.

Checks:
  - List key presence and uniqueness
  - Enum values (device-type, role, port-type, l2-mode, lag-mode, protocol …)
  - Type constraints (range, pattern, ip-address, ip-prefix)
  - leafref consistency across layers
  - YANG 'when' conditions (e.g. access-vlan mandatory when l2-mode=access)
  - mandatory leaves (bgp/local-asn, fhr/action …)
  - design-note (iida-network-model-notes): where it may appear, intent, decided-on, change-id
  - design-policy (iida-network-model-notes): theme, scope (the site / site type exists), choice, and
    'expect' words that belong to the theme
  - maintenance plans (iida-network-maintenance), when the file has 'maintenance-plans'
  - nat (iida-network-nat): pools, static entries, dynamic rules (source ACL, pool or outside interface)
  - security (iida-network-security): zones, address / service objects and groups, ordered rules per device
  - evpn-vxlan (iida-network-evpn): VTEPs, BUM replication, L2 VNIs
  - address-plan (iida-network-address): address policies (block length, parts, usages or assign
    rules, the site types they apply to), the 'address-block' parameter of the sites they apply
    to, and the allocations of on-demand parts
  - number-plan (iida-network-number): number policies per kind (ranges with usage, rules, AS
    scope, ledger) and the allocation ledger
  - sites (iida-network-model-sites): regions, site types, sites, WAN circuits, overlays, and the
    device location (site-id refers to sites/site when present, floor / floor-level)
"""

from __future__ import annotations
import argparse
import ipaddress
import re
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import yang_schema  # noqa: E402  (同じフォルダ。YANG のモジュールから置いてよいキーを読む)

# ── YANG enumeration sets ─────────────────────────────────────────────────────

DEVICE_TYPE  = {"router","switch","server","firewall","host","load-balancer"}
DEVICE_ROLE  = {"spine","leaf","core","distribution","access","border","oob","other"}
PORT_TYPE    = {"ethernet","ethernet-copper","ethernet-fiber","serial","other"}
L2_MODE      = {"access","trunk","layer3"}
STP_MODE = {"rapid-pvst","pvst","mst"}
VTP_MODE     = {"transparent","off"}
PROT_PROFILE = {"edge","uplink","none"}
PROT_KEYS    = {"storm-control","port-security","ip-source-guard","ipv6-ra-guard","dot1x","auto-qos-voip","poe",
                "udld","loop-detection","trust"}
OSPF_AUTH    = {"md5","hmac-sha-256"}
UDLD_PORT    = {"normal","aggressive","none"}
UDLD_GLOBAL  = {"enable","aggressive","none"}
RE_POLICY_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")
VLAN_LIST    = re.compile(r"^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$")
LAG_MODE     = {"static","lacp-active","lacp-passive"}
LACP_RATE    = {"slow","fast"}
FHR_PROTO    = {"vrrp","hsrp","glbp"}
RT_ACTION    = {"permit","deny"}
BGP_AF       = {"ipv4-unicast","ipv6-unicast","vpnv4-unicast","vpnv6-unicast","l2vpn-evpn"}
UNICAST_AF   = {"ipv4-unicast","ipv6-unicast"}
ISIS_TYPE    = {"level-1","level-2-only","level-1-2"}
ISIS_NETTYPE = {"broadcast","point-to-point"}
MGMT_ACCESS = {"ping","ssh","https","http","snmp","telnet"}
NETWORK_ROLE = {"lan","wan","dmz"}
SRV6_FORMAT  = {"usid-f3216"}
OSPF_AREA_T  = {"standard","stub","nssa"}
REDIST_SRC   = {"connected","static","ospf","bgp","rip"}
REDIST_DST   = {"ospf","bgp"}

RE_DEVICE_ID = re.compile(r'^[a-zA-Z0-9_-]+$')
RE_IF_ID     = re.compile(r'^[a-zA-Z0-9_./-]+$')
RE_RD_RT     = re.compile(r'^(?:[0-9]+|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):[0-9]+$')
RE_ISIS_NET  = re.compile(r'^[0-9a-fA-F]{2}(?:\.[0-9a-fA-F]{4}){3,9}\.00$')
RE_NAME      = re.compile(r'^[a-zA-Z0-9_.-]+$')
RE_AAA_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_\-]{0,30}$")
RE_AAA_IPV4 = re.compile(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$")
RE_SECRET_REF = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,63}$')
RE_SYSTEM_IP = re.compile(r'^[0-9]{1,3}(\.[0-9]{1,3}){3}$')
RE_SDWAN_WORD = re.compile(r'^[a-z0-9-]{1,32}$')
SDWAN_ADVERTISE = {"connected","static","ospf","bgp"}
RE_CHG_ID    = re.compile(r'^CHG-[0-9]{4}-[0-9]+$')
RE_DATE      = re.compile(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}$')
RISK_LEVEL   = {"low","medium","high"}
PLAN_STATUS  = {"planned","in-progress","completed","cancelled"}
MAINT_SCOPE  = {"device-only","including-links","including-downstream"}
CIRCUIT_SVC  = {"internet","ip-vpn","wide-area-ethernet","leased-line","dark-fiber","mobile","other"}
CIRCUIT_ROLE = {"primary","backup"}
RE_PARAM = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]*$")
IPSEC_NAMES  = {"ike-proposal","ike-policy","keyring","keyring-peer","ike-profile","transform-set","ipsec-profile","phase2"}
RE_IPSEC_ID  = re.compile(r"^[!-~]{1,63}$")
RE_OBJ_NAME  = re.compile(r"^[!-~]{1,64}$")
OVERLAY_TYPE = {"ipsec","gre","dmvpn","sd-wan","other"}
OVERLAY_TOPO = {"hub-and-spoke","full-mesh","point-to-point"}
OVERLAY_ROLE = {"hub","spoke","peer"}
IPSEC_ENC    = {"aes-128","aes-192","aes-256","aes-128-gcm","aes-256-gcm","3des","des"}
IPSEC_INTEG  = {"sha256","sha384","sha512","sha1","md5"}
ADDR_ROLE    = {"network-device","client","server","reserved"}

# Where design-note (iida-network-model-notes) may appear. Paths are schema paths
# below network-model ('' is network-model itself); list indices are dropped.
DESIGN_NOTE_PARENTS = {
    "",
    "physical-layer/device", "physical-layer/device/interface", "physical-layer/device/mirror-session", "physical-layer/physical-connection",
    "layer2-layer/vlan", "layer2-layer/layer2-interface-config", "layer2-layer/link-aggregation", "layer2-layer/mlag-domain",
    "layer2-layer/spanning-tree", "layer2-layer/spanning-tree/mst", "layer2-layer/spanning-tree/device",
    "layer2-layer/vtp", "layer2-layer/vtp/device", "layer2-layer/multicast-snooping",
    "layer2-layer/port-protection", "layer2-layer/port-protection/device",
    "layer3-layer/ip-subnet", "layer3-layer/layer3-interface-config", "layer3-layer/vrf",
    "layer3-layer/static-route", "layer3-layer/static-arp", "layer3-layer/first-hop-redundancy", "layer3-layer/route-policy",
    "layer3-layer/routing-config", "layer3-layer/routing-config/bgp/peer-group",
    "layer3-layer/routing-config/bgp/neighbor", "layer3-layer/routing-config/ospf/area",
    "layer3-layer/routing-config/bgp/network", "layer3-layer/routing-config/bgp/aggregate",
    "layer3-layer/bgp-session",
    "management", "management/device-management",
    "services", "services/device-services",
    "acl/acl-set", "qos/policy-set", "nat/nat-instance", "layer3-layer/routing-config/srv6/locator",
    "sites", "sites/region", "sites/site-type", "sites/site", "sites/circuit",
    "sites/overlay",
    "security/zone", "security/address", "security/address-group", "security/service",
    "security/service-group", "security/policy", "security/policy/rule",
    "evpn-vxlan", "evpn-vxlan/vtep", "evpn-vxlan/l2vni",
    "address-plan", "address-plan/policy", "address-plan/allocation", "address-plan/advertisement-exception",
    "number-plan", "number-plan/policy", "number-plan/allocation",
}
DESIGN_NOTE_KEYS = {"intent", "decided-by", "decided-on", "change-id", "reference"}

# design-policy (iida-network-model-notes): theme → the words of 'expect' that belong to it
POLICY_EXPECT: dict[str, set[str]] = {
    "gateway-stp": {"gateway-redundant", "root-aligned", "primary-split", "primary-single", "backup-root-set", "mode-mst", "mode-rapid-pvst"},
    "vrf": {"vrf-isolated", "exchange-two-way", "shared-hub", "intra-vrf-full", "rd-unique"},
    **{t: set() for t in ("purpose", "physical", "segment", "routing", "fabric", "wan", "ipsec", "sdwan", "edge-protection", "acl",
                          "firewall", "nat", "qos", "management", "numbering")},
}
DESIGN_POLICY_KEYS = {"theme", "scope", "choice", "rationale", "alternative", "residual-risk", "expect", "reference"}
# words that cannot hold at the same time
POLICY_CONFLICT = ({"primary-split", "primary-single"}, {"mode-mst", "mode-rapid-pvst"}, {"vrf-isolated", "shared-hub"})


# ── helper ────────────────────────────────────────────────────────────────────

_SCHEMA: dict | None = None

def _list(obj: Any) -> list:
    """Return obj as a list, treating None as []."""
    return obj if isinstance(obj, list) else []


def _dict(obj: Any) -> dict:
    return obj if isinstance(obj, dict) else {}


# ── Validator ─────────────────────────────────────────────────────────────────

def _version_param(block_parameter: str) -> str:
    """Site parameter that keeps a site on an older version of the policy for that block."""
    return "address-policy-version" if block_parameter == "address-block" else f"{block_parameter}-policy-version"


class Validator:
    def __init__(self, data: dict, filename: str) -> None:
        self.data     = data
        self.filename = filename
        self.errors:   list[str] = []
        self.warnings: list[str] = []

        # collected keys for leafref resolution
        self.device_ids:       set[str]       = set()
        self.iface_ids:        dict[str, set[str]] = {}   # device_id → {if_id}
        self.vlan_ids:         set[int]        = set()
        self.subnet_ids:       set[str]        = set()
        self.lag_ids:          dict[str, set[str]] = {}   # device_id → {lag_id}
        self.route_policy_names: set[str]      = set()
        self.acl_names:        set[str]        = set()
        self.qos_names:        set[str]        = set()
        self.site_ids:         set[str] | None = None     # None: the model has no sites/site
        self.device_loc:       dict[str, dict] = {}       # device_id → location
        self.floor_levels:     dict[tuple, tuple] = {}    # (site, building, floor) → (level, path)

    # ── reporting ──────────────────────────────────────────────────────────────

    def err(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    # ── type checkers ──────────────────────────────────────────────────────────

    def chk_ip_prefix(self, val: Any, path: str) -> None:
        if not isinstance(val, str):
            self.err(f"{path}: expected ip-prefix string, got {type(val).__name__} {val!r}")
            return
        try:
            ipaddress.ip_interface(val)
        except ValueError:
            self.err(f"{path}: invalid ip-prefix {val!r}")

    def chk_ip_address(self, val: Any, path: str) -> None:
        if not isinstance(val, str):
            self.err(f"{path}: expected ip-address string, got {type(val).__name__} {val!r}")
            return
        try:
            ipaddress.ip_address(val)
        except ValueError:
            self.err(f"{path}: invalid ip-address {val!r}")

    def chk_enum(self, val: Any, allowed: set, path: str) -> None:
        if val not in allowed:
            self.err(f"{path}: invalid enum {val!r}, expected one of {sorted(allowed)}")

    def chk_pattern(self, val: Any, pat: re.Pattern, path: str) -> None:
        if not isinstance(val, str) or not pat.match(val):
            self.err(f"{path}: {val!r} does not match pattern {pat.pattern}")

    def chk_uint(self, val: Any, lo: int, hi: int, path: str) -> None:
        if not isinstance(val, int) or isinstance(val, bool):
            self.err(f"{path}: expected integer, got {type(val).__name__} {val!r}")
            return
        if not (lo <= val <= hi):
            self.err(f"{path}: value {val} out of range [{lo}..{hi}]")

    def chk_mst(self, stp: dict) -> set:
        """spanning-tree/mst: the MST region. Written only when some switch runs mode mst; a VLAN is mapped
        to one instance only. Returns the instance ids."""
        mst = stp.get("mst")
        if mst is None:
            return set()
        p = "layer2-layer.spanning-tree.mst"
        if not isinstance(mst, dict):
            self.err(f"{p}: must be a mapping")
            return set()
        if stp.get("mode") != "mst" and not any(x.get("mode") == "mst" for x in _list(stp.get("device"))):
            self.err(f"{p}: no switch runs mode mst (spanning-tree.mode or device[].mode)")
        name = mst.get("region-name")
        if name is None:
            self.err(f"{p}: 'region-name' is mandatory")
        elif not isinstance(name, str) or not 1 <= len(name) <= 32:
            self.err(f"{p}.region-name: expected a string of 1..32 characters, got {name!r}")
        if mst.get("revision") is None:
            self.err(f"{p}: 'revision' is mandatory")
        else:
            self.chk_uint(mst["revision"], 0, 65535, f"{p}.revision")
        ids: set = set()
        owner: dict[int, Any] = {}
        insts = _list(mst.get("instance"))
        if not insts:
            self.err(f"{p}.instance: at least one instance is required")
        for i, x in enumerate(insts):
            iid = x.get("id")
            q = f"{p}.instance[{iid if iid is not None else i}]"
            if iid is None:
                self.err(f"{q}: missing key 'id'")
                continue
            self.chk_uint(iid, 1, 4094, f"{q}.id")
            if iid in ids:
                self.err(f"{q}: duplicate id")
            ids.add(iid)
            vl = x.get("vlans")
            if vl is None:
                self.err(f"{q}: 'vlans' is mandatory")
                continue
            vl = str(vl)
            if not VLAN_LIST.match(vl):
                self.chk_pattern(vl, VLAN_LIST, f"{q}.vlans")
                continue
            for part in vl.split(","):
                a, _, b = part.partition("-")
                lo, hi = int(a), int(b or a)
                if not (1 <= lo <= hi <= 4094):
                    self.err(f"{q}.vlans: {part!r} is not a VLAN range in 1..4094")
                    continue
                for v in range(lo, hi + 1):
                    if v in owner and owner[v] != iid:
                        self.err(f"{q}.vlans: VLAN {v} is already mapped to instance {owner[v]} (a VLAN belongs to one instance)")
                        break
                    owner[v] = iid
        return ids

    # ── leafref helpers ────────────────────────────────────────────────────────

    def chk_keys(self, obj: dict, allowed: set, path: str) -> None:
        for k in obj:
            if k not in allowed:
                self.err(f"{path}: unknown key {k!r}, expected one of {sorted(allowed)}")

    def chk_bool(self, val: Any, path: str) -> None:
        if not isinstance(val, bool):
            self.err(f"{path}: expected boolean, got {val!r}")

    def chk_bgp_session(self, x: dict, p: str) -> None:
        """BGP session options (grouping bgp-session-options): of a peer group or a neighbor."""
        if "auth-secret-ref" in x and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", str(x["auth-secret-ref"])):
            self.err(f"{p}.auth-secret-ref: write the name of the secret (letters, digits and _, up to 64), not its value")
        if "bfd" in x:
            self.chk_bool(x["bfd"], f"{p}.bfd")
        if "update-source" in x:
            self.chk_pattern(str(x["update-source"]), RE_IF_ID, f"{p}.update-source")
        if "ebgp-multihop" in x:
            self.chk_uint(x["ebgp-multihop"], 2, 255, f"{p}.ebgp-multihop")
        if "allow-own-as" in x:
            self.chk_uint(x["allow-own-as"], 1, 10, f"{p}.allow-own-as")
        ka, hold = x.get("keepalive-seconds"), x.get("hold-seconds")
        if (ka is None) != (hold is None):
            self.err(f"{p}: write both keepalive-seconds and hold-seconds")
        if ka is not None:
            self.chk_uint(ka, 0, 21845, f"{p}.keepalive-seconds")
        if hold is not None:
            self.chk_uint(hold, 0, 65535, f"{p}.hold-seconds")
            if hold in (1, 2):
                self.err(f"{p}.hold-seconds: {hold} is not allowed (0 or 3..65535)")
            elif isinstance(ka, int) and isinstance(hold, int) and ka and hold and ka >= hold:
                self.err(f"{p}: keepalive-seconds {ka} must be shorter than hold-seconds {hold}")

    def chk_reachability(self, rt: dict, p: str) -> None:
        """Monitor of a static route (static-route/reachability)."""
        m = rt["reachability"]
        if not isinstance(m, dict):
            self.err(f"{p}: expected a container (target, source-interface-id, interval-seconds)")
            return
        self.chk_keys(m, {"target", "source-interface-id", "interval-seconds", "object-ids"}, p)
        for k in ("target", "source-interface-id", "interval-seconds"):
            if m.get(k) is None:
                self.err(f"{p}.{k}: missing")
        if m.get("target") is not None:
            if ":" in str(m["target"]):
                self.err(f"{p}.target: IPv4 only")
            else:
                self.chk_ip_address(str(m["target"]), f"{p}.target")
        if m.get("source-interface-id") is not None:
            self.chk_pattern(str(m["source-interface-id"]), RE_IF_ID, f"{p}.source-interface-id")
        if m.get("interval-seconds") is not None:
            self.chk_uint(m["interval-seconds"], 1, 604800, f"{p}.interval-seconds")
        if rt.get("next-hop") == "blackhole":
            self.err(f"{p}: a blackhole route has no reachability")
        ids = m.get("object-ids")
        if ids is not None:
            if not isinstance(ids, dict):
                self.err(f"{p}.object-ids: expected a container (ip-sla, track)")
                return
            self.chk_keys(ids, {"ip-sla", "track"}, f"{p}.object-ids")
            for k, hi in (("ip-sla", 2147483647), ("track", 1000)):
                if k in ids:
                    self.chk_uint(ids[k], 1, hi, f"{p}.object-ids.{k}")

    def chk_ospf_interface(self, r: dict, p: str) -> None:
        """OSPF options of an interface (layer3-interface-config/routing)."""
        for k in ("ospf-passive", "ospf-cost", "ospf-bfd", "ospf-authentication"):
            if k in r and r.get("ospf-area") is None:
                self.err(f"{p}.{k}: needs ospf-area on the same interface")
        if "ospf-passive" in r:
            self.chk_bool(r["ospf-passive"], f"{p}.ospf-passive")
        if "ospf-cost" in r:
            self.chk_uint(r["ospf-cost"], 1, 65535, f"{p}.ospf-cost")
        if "ospf-bfd" in r:
            self.chk_bool(r["ospf-bfd"], f"{p}.ospf-bfd")
        for k in ("ospfv3-passive", "ospfv3-cost"):
            if k in r and r.get("ospfv3-area") is None:
                self.err(f"{p}.{k}: needs ospfv3-area on the same interface")
        if "ospfv3-passive" in r:
            self.chk_bool(r["ospfv3-passive"], f"{p}.ospfv3-passive")
        if "ospfv3-cost" in r:
            self.chk_uint(r["ospfv3-cost"], 1, 65535, f"{p}.ospfv3-cost")
        if "ospf-authentication" in r:
            a, q = r["ospf-authentication"], f"{p}.ospf-authentication"
            if not isinstance(a, dict):
                self.err(f"{q}: must be a mapping")
                return
            self.chk_keys(a, {"type", "key-id", "auth-secret-ref"}, q)
            if "type" in a:
                self.chk_enum(a["type"], OSPF_AUTH, f"{q}.type")
            if "key-id" not in a:
                self.err(f"{q}: 'key-id' is mandatory")
            else:
                self.chk_uint(a["key-id"], 1, 255, f"{q}.key-id")
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", str(a.get("auth-secret-ref") or "")):
                self.err(f"{q}.auth-secret-ref: write the name of the secret (letters, digits and _, up to 64), not its value")

    def chk_prot_settings(self, x: dict, p: str) -> None:
        """Port protection settings (grouping port-protection-settings)."""
        self.chk_keys(x, PROT_KEYS, p)
        if "loop-detection" in x:
            ld, q = x["loop-detection"], f"{p}.loop-detection"
            if not isinstance(ld, dict):
                self.err(f"{q}: must be a mapping")
            else:
                self.chk_keys(ld, {"enabled", "interval-seconds", "action"}, q)
                if "enabled" in ld:
                    self.chk_bool(ld["enabled"], f"{q}.enabled")
                if "interval-seconds" in ld:
                    self.chk_uint(ld["interval-seconds"], 1, 10, f"{q}.interval-seconds")
                if "action" in ld:
                    self.chk_enum(ld["action"], {"disable-port", "log"}, f"{q}.action")
        for k in ("ip-source-guard", "ipv6-ra-guard", "dot1x", "auto-qos-voip", "trust"):
            if k in x:
                self.chk_bool(x[k], f"{p}.{k}")
        if "udld" in x:
            self.chk_enum(x["udld"], UDLD_PORT, f"{p}.udld")
        sc = x.get("storm-control")
        if "storm-control" in x:
            if not isinstance(sc, dict):
                self.err(f"{p}.storm-control: must be a mapping")
            else:
                self.chk_keys(sc, {"enabled", "broadcast", "multicast", "unicast", "action"}, f"{p}.storm-control")
                if "enabled" in sc:
                    self.chk_bool(sc["enabled"], f"{p}.storm-control.enabled")
                for t in ("broadcast", "multicast", "unicast"):
                    if t in sc and (isinstance(sc[t], bool) or not isinstance(sc[t], (int, float))
                                    or not 0 <= sc[t] <= 100 or round(sc[t], 2) != sc[t]):
                        self.err(f"{p}.storm-control.{t}: {sc[t]!r} is not a percent 0..100 with at most 2 decimals")
                if "action" in sc:
                    self.chk_enum(sc["action"], {"shutdown", "trap"}, f"{p}.storm-control.action")
                if sc.get("enabled", True) is not False and not any(t in sc for t in ("broadcast", "multicast", "unicast")):
                    self.err(f"{p}.storm-control: write a level (broadcast, multicast or unicast) or enabled: false")
        ps = x.get("port-security")
        if "port-security" in x:
            if not isinstance(ps, dict):
                self.err(f"{p}.port-security: must be a mapping")
            else:
                self.chk_keys(ps, {"enabled", "maximum", "violation", "sticky"}, f"{p}.port-security")
                for k in ("enabled", "sticky"):
                    if k in ps:
                        self.chk_bool(ps[k], f"{p}.port-security.{k}")
                if "maximum" in ps:
                    self.chk_uint(ps["maximum"], 1, 8192, f"{p}.port-security.maximum")
                elif ps.get("enabled", True) is not False:
                    self.err(f"{p}.port-security: 'maximum' is mandatory (or enabled: false)")
                if "violation" in ps:
                    self.chk_enum(ps["violation"], {"protect", "restrict", "shutdown"}, f"{p}.port-security.violation")
        po = x.get("poe")
        if "poe" in x:
            if not isinstance(po, dict):
                self.err(f"{p}.poe: must be a mapping")
            else:
                self.chk_keys(po, {"mode", "max-milliwatts"}, f"{p}.poe")
                if "mode" in po:
                    self.chk_enum(po["mode"], {"auto", "never"}, f"{p}.poe.mode")
                if "max-milliwatts" in po:
                    self.chk_uint(po["max-milliwatts"], 4000, 60000, f"{p}.poe.max-milliwatts")
                    if po.get("mode") == "never":
                        self.err(f"{p}.poe.max-milliwatts: only with mode auto")

    def chk_port_protection(self, pp: Any) -> None:
        """layer2-layer/port-protection."""
        if pp is None:
            return
        p = "layer2-layer.port-protection"
        if not isinstance(pp, dict):
            self.err(f"{p}: must be a mapping")
            return
        sw = {"dhcp-snooping", "arp-inspection", "udld", "dot1x"}
        self.chk_keys(pp, sw | {"ra-guard-policy", "edge", "uplink", "device", "design-note"}, p)

        def switch_wide(x: dict, q: str) -> None:
            for k in ("dhcp-snooping", "arp-inspection"):
                if k in x:
                    v = x[k]
                    if v is None:
                        continue
                    if not isinstance(v, dict):
                        self.err(f"{q}.{k}: must be a mapping")
                        continue
                    self.chk_keys(v, {"enabled", "vlans"}, f"{q}.{k}")
                    if "enabled" in v:
                        self.chk_bool(v["enabled"], f"{q}.{k}.enabled")
                    if "vlans" in v:
                        self.chk_pattern(str(v["vlans"]), VLAN_LIST, f"{q}.{k}.vlans")
            if "udld" in x:
                self.chk_enum(x["udld"], UDLD_GLOBAL, f"{q}.udld")
            if "dot1x" in x:
                v = x["dot1x"]
                if not isinstance(v, dict):
                    self.err(f"{q}.dot1x: must be a mapping")
                else:
                    self.chk_keys(v, {"enabled", "radius-group", "unauthenticated-vlan"}, f"{q}.dot1x")
                    if "unauthenticated-vlan" in v:
                        self.chk_uint(v["unauthenticated-vlan"], 1, 4094, f"{q}.dot1x.unauthenticated-vlan")
                    if "enabled" in v:
                        self.chk_bool(v["enabled"], f"{q}.dot1x.enabled")
                    if v.get("enabled", True) is not False and not v.get("radius-group"):
                        self.err(f"{q}.dot1x: 'radius-group' is mandatory (or enabled: false)")

        switch_wide(pp, p)
        if "ra-guard-policy" in pp:
            self.chk_pattern(pp["ra-guard-policy"], RE_POLICY_NAME, f"{p}.ra-guard-policy")
        for role in ("edge", "uplink"):
            if role in pp:
                if not isinstance(pp[role], dict):
                    self.err(f"{p}.{role}: must be a mapping")
                else:
                    self.chk_prot_settings(pp[role], f"{p}.{role}")
        seen = set()
        for i, x in enumerate(_list(pp.get("device"))):
            did = x.get("device-id")
            q = f"{p}.device[{did if did else i}]"
            if not did:
                self.err(f"{q}: missing key 'device-id'")
                continue
            if did in seen:
                self.err(f"{q}: duplicate device-id")
            seen.add(did)
            self.chk_device_ref(did, q)
            self.chk_keys(x, sw | {"device-id", "design-note"}, q)
            switch_wide(x, q)

    def chk_device_ref(self, did: Any, path: str) -> bool:
        if did not in self.device_ids:
            self.err(f"{path}: leafref to unknown device-id {did!r}")
            return False
        return True

    def chk_iface_ref(self, did: str, ifid: Any, path: str) -> None:
        if did in self.device_ids and ifid not in self.iface_ids.get(did, set()):
            self.err(f"{path}: leafref to unknown interface-id {ifid!r} on device {did!r}")

    def chk_vlan_ref(self, vid: Any, path: str) -> None:
        if vid not in self.vlan_ids:
            self.err(f"{path}: leafref to unknown vlan-id {vid}")

    def chk_subnet_ref(self, sid: Any, path: str) -> None:
        if sid not in self.subnet_ids:
            self.err(f"{path}: leafref to unknown subnet-id {sid!r}")

    def chk_policy_ref(self, name: Any, path: str) -> None:
        if name not in self.route_policy_names:
            self.err(f"{path}: leafref to unknown route-policy {name!r}")

    # ── Phase 0: collect keys ─────────────────────────────────────────────────

    def _collect_keys(self) -> None:
        nm   = _dict(self.data.get("network-model"))
        phys = _dict(nm.get("physical-layer"))
        for dev in _list(phys.get("device")):
            did = dev.get("device-id")
            if did:
                self.device_ids.add(did)
                self.device_loc[did] = _dict(dev.get("location"))
                self.iface_ids[did] = {
                    i["interface-id"]
                    for i in _list(dev.get("interface"))
                    if i.get("interface-id")
                }

        st = _dict(nm.get("sites"))
        # IPsec tunnel interfaces (sites/overlay/tunnel): zones and layer3-interface-config may name them
        for o in _list(st.get("overlay")):
            for t in _list(_dict(o).get("tunnel")):
                for k in ("a", "b"):
                    e = _dict(_dict(t).get(k))
                    did, ifid = e.get("device-id"), e.get("interface-id")
                    if not did or not ifid:
                        continue
                    if ifid in self.iface_ids.get(did, set()):
                        self.err(f"sites.overlay[{_dict(o).get('overlay-id')}].tunnel[{_dict(t).get('tunnel-id')}].{k}.interface-id: "
                                 f"{ifid!r} is already an interface of {did!r}")
                    self.iface_ids.setdefault(did, set()).add(ifid)
        if "site" in st:
            self.site_ids = {str(_dict(x).get("site-id")) for x in _list(st.get("site")) if _dict(x).get("site-id")}

        l2 = _dict(nm.get("layer2-layer"))
        for vlan in _list(l2.get("vlan")):
            vid = vlan.get("vlan-id")
            if vid is not None:
                self.vlan_ids.add(vid)
        for lag in _list(l2.get("link-aggregation")):
            did = lag.get("device-id")
            lid = lag.get("lag-id")
            if did and lid:
                self.lag_ids.setdefault(did, set()).add(lid)

        l3 = _dict(nm.get("layer3-layer"))
        for sub in _list(l3.get("ip-subnet")):
            sid = sub.get("subnet-id")
            if sid:
                self.subnet_ids.add(sid)
        for rp in _list(l3.get("route-policy")):
            if rp.get("name"):
                self.route_policy_names.add(rp["name"])

    # ── physical-layer ────────────────────────────────────────────────────────

    def _validate_physical(self, phys: dict) -> None:
        seen_dids: set[str] = set()
        for i, dev in enumerate(_list(phys.get("device"))):
            p = f"physical-layer.device[{i}]"
            did = dev.get("device-id")
            if not did:
                self.err(f"{p}: missing required key 'device-id'")
            else:
                self.chk_pattern(did, RE_DEVICE_ID, f"{p}.device-id")
                if did in seen_dids:
                    self.err(f"{p}: duplicate device-id {did!r}")
                seen_dids.add(did)
                p = f"physical-layer.device[{did}]"

            if "device-type" in dev:
                self.chk_enum(dev["device-type"], DEVICE_TYPE, f"{p}.device-type")
            if "managed" in dev:
                self.chk_bool(dev["managed"], f"{p}.managed")
            if "role" in dev:
                self.chk_enum(dev["role"], DEVICE_ROLE, f"{p}.role")
            if "loopback" in dev:
                self.chk_ip_prefix(dev["loopback"], f"{p}.loopback")
            if "asn" in dev:
                self.chk_uint(dev["asn"], 1, 4_294_967_295, f"{p}.asn")
            loc = _dict(dev.get("location"))
            if "rack-unit" in loc:
                self.chk_uint(loc["rack-unit"], 1, 52, f"{p}.location.rack-unit")
            self._check_location(loc, f"{p}.location")

            seen_ifids: set[str] = set()
            for j, iface in enumerate(_list(dev.get("interface"))):
                ip = f"{p}.interface[{j}]"
                ifid = iface.get("interface-id")
                if not ifid:
                    self.err(f"{ip}: missing required key 'interface-id'")
                else:
                    self.chk_pattern(ifid, RE_IF_ID, f"{ip}.interface-id")
                    if ifid in seen_ifids:
                        self.err(f"{ip}: duplicate interface-id {ifid!r}")
                    seen_ifids.add(ifid)
                    ip = f"{p}.interface[{ifid}]"
                if "port-type" in iface:
                    self.chk_enum(iface["port-type"], PORT_TYPE, f"{ip}.port-type")
                if "port-speed-gbps" in iface:
                    self.chk_uint(iface["port-speed-gbps"], 0, 65_535, f"{ip}.port-speed-gbps")
                if "ip-address" in iface:
                    self.chk_ip_prefix(iface["ip-address"], f"{ip}.ip-address")

        seen_cids: set[str] = set()
        for i, conn in enumerate(_list(phys.get("physical-connection"))):
            p = f"physical-layer.physical-connection[{i}]"
            cid = conn.get("connection-id")
            if not cid:
                self.err(f"{p}: missing required key 'connection-id'")
            else:
                if cid in seen_cids:
                    self.err(f"{p}: duplicate connection-id {cid!r}")
                seen_cids.add(cid)
                p = f"physical-layer.physical-connection[{cid}]"

            eps = _list(conn.get("endpoint"))
            if len(eps) != 2:
                self.err(f"{p}: endpoint list must have exactly 2 entries (has {len(eps)})")

            seen_ep_dids: set[str] = set()
            for ep in eps:
                ep_did   = ep.get("device-id")
                ep_ifid  = ep.get("interface-id")
                ep_lagref = ep.get("lag-ref")
                if not ep_did:
                    self.err(f"{p}.endpoint: missing device-id")
                    continue
                if ep_did in seen_ep_dids:
                    self.err(f"{p}.endpoint[{ep_did}]: duplicate device-id")
                seen_ep_dids.add(ep_did)
                if self.chk_device_ref(ep_did, f"{p}.endpoint[{ep_did}].device-id"):
                    if ep_ifid:
                        self.chk_iface_ref(ep_did, ep_ifid,
                                           f"{p}.endpoint[{ep_did}].interface-id")
                    if ep_lagref and ep_lagref not in self.lag_ids.get(ep_did, set()):
                        self.warn(f"{p}.endpoint[{ep_did}].lag-ref: "
                                  f"'{ep_lagref}' not found in link-aggregation for device '{ep_did}'")

    # ── layer2-layer ──────────────────────────────────────────────────────────

    def _validate_l2(self, l2: dict) -> None:
        seen_vids: set[int] = set()
        for i, vlan in enumerate(_list(l2.get("vlan"))):
            p = f"layer2-layer.vlan[{i}]"
            vid = vlan.get("vlan-id")
            if vid is None:
                self.err(f"{p}: missing required key 'vlan-id'")
            else:
                self.chk_uint(vid, 1, 4094, f"{p}.vlan-id")
                if vid in seen_vids:
                    self.err(f"{p}: duplicate vlan-id {vid}")
                seen_vids.add(vid)

        seen_l2if: set[tuple] = set()
        for i, l2if in enumerate(_list(l2.get("layer2-interface-config"))):
            p = f"layer2-layer.layer2-interface-config[{i}]"
            did  = l2if.get("device-id")
            ifid = l2if.get("interface-id")
            if not did or not ifid:
                self.err(f"{p}: missing required key 'device-id' or 'interface-id'")
            else:
                key = (did, ifid)
                if key in seen_l2if:
                    self.err(f"{p}: duplicate key ({did}, {ifid})")
                seen_l2if.add(key)
                p = f"layer2-layer.layer2-interface-config[{did},{ifid}]"
                if self.chk_device_ref(did, f"{p}.device-id"):
                    self.chk_iface_ref(did, ifid, f"{p}.interface-id")

            mode = l2if.get("l2-mode")
            if mode:
                self.chk_enum(mode, L2_MODE, f"{p}.l2-mode")
            if mode == "access" and "access-vlan" not in l2if:
                self.err(f"{p}: 'access-vlan' is mandatory when l2-mode = 'access'")
            if "access-vlan" in l2if:
                self.chk_vlan_ref(l2if["access-vlan"], f"{p}.access-vlan")
            if "voice-vlan" in l2if:
                if mode != "access":
                    self.err(f"{p}: 'voice-vlan' is only allowed when l2-mode = 'access'")
                self.chk_vlan_ref(l2if["voice-vlan"], f"{p}.voice-vlan")
            for tv in _list(l2if.get("trunk-vlans")):
                self.chk_vlan_ref(tv.get("vlan-id"), f"{p}.trunk-vlans")
            if "native-vlan" in l2if:
                self.chk_vlan_ref(l2if["native-vlan"], f"{p}.native-vlan")
            for k in ("ingress-policy", "egress-policy"):   # iida-network-qos: qos-binding (leafref → policy-set/name)
                name = _dict(l2if.get("qos-binding")).get(k)
                if name is not None and name not in self.qos_names:
                    self.err(f"{p}.qos-binding.{k}: leafref to unknown qos policy-set {name!r}")
            if "protection" in l2if:
                pr = l2if["protection"]
                if mode not in ("access", "trunk"):
                    self.err(f"{p}.protection: only allowed when l2-mode is access or trunk")
                if not isinstance(pr, dict):
                    self.err(f"{p}.protection: must be a mapping")
                else:
                    if "profile" in pr:
                        self.chk_enum(pr["profile"], PROT_PROFILE, f"{p}.protection.profile")
                    self.chk_prot_settings({k: v for k, v in pr.items() if k != "profile"}, f"{p}.protection")

        seen_lag: set[tuple] = set()
        # spanning-tree (network-wide mode and per-device overrides)
        stp = l2.get("spanning-tree")
        if stp is not None and not isinstance(stp, dict):
            self.err("layer2-layer.spanning-tree: must be a mapping")
        elif stp:
            if stp.get("mode") is not None:
                self.chk_enum(stp["mode"], STP_MODE, "layer2-layer.spanning-tree.mode")
            if "bpdu-guard" in stp and not isinstance(stp["bpdu-guard"], bool):
                self.err("layer2-layer.spanning-tree.bpdu-guard: expected boolean")
            mst_ids = self.chk_mst(stp)
            seen_stp = set()
            for i, x in enumerate(_list(stp.get("device"))):
                did = x.get("device-id")
                p = f"layer2-layer.spanning-tree.device[{did if did else i}]"
                if not did:
                    self.err(f"{p}: missing key 'device-id'")
                    continue
                if did in seen_stp:
                    self.err(f"{p}: duplicate device-id")
                seen_stp.add(did)
                self.chk_device_ref(did, p)
                if x.get("mode") is not None:
                    self.chk_enum(x["mode"], STP_MODE, f"{p}.mode")
                if "bpdu-guard" in x and not isinstance(x["bpdu-guard"], bool):
                    self.err(f"{p}.bpdu-guard: expected boolean")
                seen_vp: set[str] = set()
                for j, vp in enumerate(_list(x.get("vlan-priority"))):
                    q = f"{p}.vlan-priority[{j}]"
                    vl = str(vp.get("vlans") or "") if isinstance(vp, dict) else ""
                    if not vl:
                        self.err(f"{q}: missing key 'vlans'")
                        continue
                    self.chk_pattern(vl, VLAN_LIST, f"{q}.vlans")
                    if vl in seen_vp:
                        self.err(f"{q}: duplicate vlans {vl!r}")
                    seen_vp.add(vl)
                    if vp.get("priority") is None:
                        self.err(f"{q}: 'priority' is mandatory")
                    else:
                        self.chk_uint(vp["priority"], 0, 61440, f"{q}.priority")
                seen_mp: set = set()
                for j, mp in enumerate(_list(x.get("mst-priority"))):
                    q = f"{p}.mst-priority[{j}]"
                    if mp.get("instance") is None:
                        self.err(f"{q}: missing key 'instance'")
                        continue
                    self.chk_uint(mp["instance"], 0, 4094, f"{q}.instance")
                    if mp["instance"] in seen_mp:
                        self.err(f"{q}: duplicate instance {mp['instance']!r}")
                    seen_mp.add(mp["instance"])
                    if isinstance(mp["instance"], int) and mp["instance"] and mp["instance"] not in mst_ids:
                        self.err(f"{q}.instance: instance {mp['instance']} is not in layer2-layer.spanning-tree.mst.instance "
                                 "(0 = the IST, or an instance of the region)")
                    if mp.get("priority") is None:
                        self.err(f"{q}: 'priority' is mandatory")
                    else:
                        self.chk_uint(mp["priority"], 0, 61440, f"{q}.priority")
                        if isinstance(mp["priority"], int) and mp["priority"] % 4096:
                            self.err(f"{q}.priority: {mp['priority']} is not a multiple of 4096")
                if x.get("mst-priority") and (x.get("mode") or stp.get("mode")) != "mst":
                    self.err(f"{p}.mst-priority: the switch does not run mode mst "
                             f"(mode {x.get('mode') or stp.get('mode') or 'not written'})")
                if not any(k in x for k in ("mode", "bpdu-guard", "vlan-priority", "mst-priority")):
                    self.warn(f"{p}: nothing is set (mode, bpdu-guard, vlan-priority or mst-priority)")

        self.chk_port_protection(l2.get("port-protection"))

        vtp = l2.get("vtp")
        if vtp is not None and not isinstance(vtp, dict):
            self.err("layer2-layer.vtp: must be a mapping")
        elif vtp:
            if vtp.get("mode") is not None:
                self.chk_enum(vtp["mode"], VTP_MODE, "layer2-layer.vtp.mode")
            seen_vtp = set()
            for i, x in enumerate(_list(vtp.get("device"))):
                did = x.get("device-id")
                p = f"layer2-layer.vtp.device[{did if did else i}]"
                if not did:
                    self.err(f"{p}: missing key 'device-id'")
                    continue
                if did in seen_vtp:
                    self.err(f"{p}: duplicate device-id")
                seen_vtp.add(did)
                self.chk_device_ref(did, p)
                if x.get("mode") is None:
                    self.err(f"{p}: 'mode' is mandatory")
                else:
                    self.chk_enum(x["mode"], VTP_MODE, f"{p}.mode")

        for i, lag in enumerate(_list(l2.get("link-aggregation"))):
            p = f"layer2-layer.link-aggregation[{i}]"
            did = lag.get("device-id")
            lid = lag.get("lag-id")
            if not did or not lid:
                self.err(f"{p}: missing required key 'device-id' or 'lag-id'")
            else:
                key = (did, lid)
                if key in seen_lag:
                    self.err(f"{p}: duplicate key ({did}, {lid})")
                seen_lag.add(key)
                p = f"layer2-layer.link-aggregation[{did},{lid}]"
                self.chk_device_ref(did, f"{p}.device-id")
                self.chk_pattern(lid, RE_IF_ID, f"{p}.lag-id")

            if "mode" in lag:
                self.chk_enum(lag["mode"], LAG_MODE, f"{p}.mode")
            if "lacp-rate" in lag:
                self.chk_enum(lag["lacp-rate"], LACP_RATE, f"{p}.lacp-rate")
            if "min-links" in lag:
                self.chk_uint(lag["min-links"], 0, 65_535, f"{p}.min-links")
            for j, mi in enumerate(_list(lag.get("member-interface"))):
                mi_ifid = mi.get("interface-id")
                if did and mi_ifid:
                    self.chk_iface_ref(did, mi_ifid, f"{p}.member-interface[{j}].interface-id")
            mlag = _dict(lag.get("mlag"))
            if mlag.get("enabled"):
                peer_did = mlag.get("peer-device-id")
                if peer_did:
                    self.chk_device_ref(peer_did, f"{p}.mlag.peer-device-id")
                if "mlag-id" in mlag:
                    self.chk_uint(mlag["mlag-id"], 1, 65_535, f"{p}.mlag.mlag-id")

        seen_dom: set[str] = set()
        for i, dom in enumerate(_list(l2.get("mlag-domain"))):
            p = f"layer2-layer.mlag-domain[{i}]"
            did_ = dom.get("domain-id")
            if did_ is None or str(did_) == "":
                self.err(f"{p}: missing required key 'domain-id'")
            else:
                if str(did_) in seen_dom:
                    self.err(f"{p}: duplicate domain-id {did_!r}")
                seen_dom.add(str(did_))
                p = f"layer2-layer.mlag-domain[{did_}]"
            if "system-mac" in dom:
                self.chk_pattern(dom["system-mac"], re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$"), f"{p}.system-mac")
            mems = _list(dom.get("member"))
            if len(mems) != 2:
                self.err(f"{p}: 'member' must list exactly 2 devices, got {len(mems)}")
            seen_mem: set[str] = set()
            for j, mem in enumerate(mems):
                mp = f"{p}.member[{j}]"
                mdid = mem.get("device-id")
                if not mdid:
                    self.err(f"{mp}: missing required key 'device-id'")
                    continue
                if mdid in seen_mem:
                    self.err(f"{mp}: duplicate device-id {mdid!r}")
                seen_mem.add(mdid)
                mp = f"{p}.member[{mdid}]"
                self.chk_device_ref(mdid, f"{mp}.device-id")
                for leaf in ("peer-link", "keepalive-interface"):
                    if not mem.get(leaf):
                        self.err(f"{mp}: '{leaf}' is mandatory")
                    else:
                        self.chk_pattern(mem[leaf], RE_IF_ID, f"{mp}.{leaf}")

    # ── layer3-layer ──────────────────────────────────────────────────────────

    def _validate_l3(self, l3: dict) -> None:
        # ip-subnet
        seen_sids: set[str] = set()
        for i, sub in enumerate(_list(l3.get("ip-subnet"))):
            p = f"layer3-layer.ip-subnet[{i}]"
            sid = sub.get("subnet-id")
            if not sid:
                self.err(f"{p}: missing required key 'subnet-id'")
            else:
                if sid in seen_sids:
                    self.err(f"{p}: duplicate subnet-id {sid!r}")
                seen_sids.add(sid)
                p = f"layer3-layer.ip-subnet[{sid}]"
            if "prefix" in sub:
                self.chk_ip_prefix(sub["prefix"], f"{p}.prefix")
            if "associated-vlan-id" in sub:
                self.chk_vlan_ref(sub["associated-vlan-id"], f"{p}.associated-vlan-id")

        # layer3-interface-config
        seen_l3if: set[tuple] = set()
        for i, l3if in enumerate(_list(l3.get("layer3-interface-config"))):
            p = f"layer3-layer.layer3-interface-config[{i}]"
            did  = l3if.get("device-id")
            ifid = l3if.get("interface-id")
            if not did or not ifid:
                self.err(f"{p}: missing required key 'device-id' or 'interface-id'")
            else:
                key = (did, ifid)
                if key in seen_l3if:
                    self.err(f"{p}: duplicate key ({did}, {ifid})")
                seen_l3if.add(key)
                p = f"layer3-layer.layer3-interface-config[{did},{ifid}]"
                if self.chk_device_ref(did, f"{p}.device-id"):
                    self.chk_iface_ref(did, ifid, f"{p}.interface-id")
            for j, addr in enumerate(_list(l3if.get("addresses"))):
                ap = f"{p}.addresses[{j}]"
                if "ip-address" not in addr:
                    self.err(f"{ap}: missing required key 'ip-address'")
                else:
                    self.chk_ip_address(addr["ip-address"], f"{ap}.ip-address")
                if "prefix-length" in addr:
                    self.chk_uint(addr["prefix-length"], 0, 128, f"{ap}.prefix-length")
                if "associated-subnet-id" in addr:
                    self.chk_subnet_ref(addr["associated-subnet-id"], f"{ap}.associated-subnet-id")
            if "vrf" in l3if and l3if["vrf"] not in self.vrf_names:
                self.err(f"{p}.vrf: leafref to unknown vrf {l3if['vrf']!r}")
            rt_ = _dict(l3if.get("routing"))
            self.chk_ospf_interface(rt_, f"{p}.routing")
            if "isis-network-type" in rt_:
                self.chk_enum(rt_["isis-network-type"], ISIS_NETTYPE, f"{p}.routing.isis-network-type")
            if "isis-metric" in rt_:
                self.chk_uint(rt_["isis-metric"], 1, 16777214, f"{p}.routing.isis-metric")
            if rt_.get("isis-enabled") is True and did and not _dict(self.rc_by_dev.get(did, {})).get("isis"):
                self.err(f"{p}.routing.isis-enabled: device {did!r} has no routing-config/isis")
            if "dhcp-server" in l3if:
                dsv = _dict(l3if.get("dhcp-server"))
                for j, ex in enumerate(_list(dsv.get("excluded-address"))):
                    ex = _dict(ex)
                    if "low" not in ex:
                        self.err(f"{p}.dhcp-server.excluded-address[{j}]: missing required key 'low'")
                    for k in ("low", "high"):
                        if k in ex:
                            self.chk_ip_address(ex[k], f"{p}.dhcp-server.excluded-address[{j}].{k}")
                for j, a_ in enumerate(_list(dsv.get("dns-server"))):
                    self.chk_ip_address(a_, f"{p}.dhcp-server.dns-server[{j}]")
                if "lease-days" in dsv:
                    self.chk_uint(dsv["lease-days"], 1, 365, f"{p}.dhcp-server.lease-days")
            if l3if.get("dhcp-client") not in (None, True, False):
                self.err(f"{p}.dhcp-client: must be boolean")
            elif l3if.get("dhcp-client") and any(":" not in str(_dict(a).get("ip-address", "")) for a in _list(l3if.get("addresses"))):
                self.err(f"{p}.dhcp-client: an IPv4 address in addresses and dhcp-client: true cannot be used together")
            if "network-role" in l3if:
                self.chk_enum(l3if["network-role"], NETWORK_ROLE, f"{p}.network-role")
            if l3if.get("proxy-arp") not in (None, True, False):
                self.err(f"{p}.proxy-arp: must be boolean")
            if l3if.get("ipv6-ra-suppress") not in (None, "periodic", "all"):
                self.err(f"{p}.ipv6-ra-suppress: must be periodic or all")
            if "tcp-mss" in l3if:
                self.chk_uint(l3if["tcp-mss"], 500, 1460, f"{p}.tcp-mss")
            if "ip-mtu" in l3if:
                self.chk_uint(l3if["ip-mtu"], 68, 9216, f"{p}.ip-mtu")
            if "bfd" in l3if:
                b = l3if["bfd"]
                if b is not None and not isinstance(b, dict):
                    self.err(f"{p}.bfd: must be a container (min-tx-ms, min-rx-ms, multiplier; {{}} for the defaults)")
                b = _dict(b)
                self.chk_keys(b, {"min-tx-ms", "min-rx-ms", "multiplier"}, f"{p}.bfd")
                for k, lo, hi in (("min-tx-ms", 50, 60000), ("min-rx-ms", 50, 60000), ("multiplier", 3, 50)):
                    if k in b:
                        self.chk_uint(b[k], lo, hi, f"{p}.bfd.{k}")
            mga = _list(l3if.get("management-access"))
            for j, x in enumerate(mga):
                self.chk_enum(x, MGMT_ACCESS, f"{p}.management-access[{j}]")
            if len(set(map(str, mga))) != len(mga):
                self.err(f"{p}.management-access: duplicate protocol")
            relays = _list(l3if.get("dhcp-relay-address"))
            for j, ra in enumerate(relays):
                self.chk_ip_address(ra, f"{p}.dhcp-relay-address[{j}]")
            if len(set(map(str, relays))) != len(relays):
                self.err(f"{p}.dhcp-relay-address: duplicate address")
            ab = l3if.get("acl-binding")
            if ab is not None and not isinstance(ab, dict):     # 形の誤り (一覧で書いた) を黙って通さない
                self.err(f"{p}.acl-binding: must be a container with ingress / egress (got {type(ab).__name__})")
            elif isinstance(ab, dict) and set(ab) - {"ingress", "egress"}:
                self.err(f"{p}.acl-binding: unknown keys {sorted(set(ab) - {'ingress', 'egress'})} (ingress / egress only)")
            for k in ("ingress", "egress"):     # iida-network-acl: acl-binding (leafref → acl-set/name)
                name = _dict(l3if.get("acl-binding")).get(k)
                if name is not None and name not in self.acl_names:
                    self.err(f"{p}.acl-binding.{k}: leafref to unknown acl-set {name!r}")
            nd = l3if.get("nat-direction")                      # iida-network-nat: nat-direction (inside / outside)
            if nd is not None and not isinstance(nd, dict):
                self.err(f"{p}.nat-direction: must be a container with inside / outside (got {type(nd).__name__})")
            for k, v in _dict(nd).items():
                if k in ("inside", "outside"):
                    self.chk_bool(v, f"{p}.nat-direction.{k}")
            for k in ("ingress-policy", "egress-policy"):   # iida-network-qos: qos-binding (leafref → policy-set/name)
                name = _dict(l3if.get("qos-binding")).get(k)
                if name is not None and name not in self.qos_names:
                    self.err(f"{p}.qos-binding.{k}: leafref to unknown qos policy-set {name!r}")

        # host-config
        seen_hc: set[str] = set()
        for i, hc in enumerate(_list(l3.get("host-config"))):
            p = f"layer3-layer.host-config[{i}]"
            did = hc.get("device-id")
            if not did:
                self.err(f"{p}: missing required key 'device-id'")
            else:
                if did in seen_hc:
                    self.err(f"{p}: duplicate device-id {did!r}")
                seen_hc.add(did)
                p = f"layer3-layer.host-config[{did}]"
                self.chk_device_ref(did, f"{p}.device-id")
            if "primary-ip-address" in hc:
                self.chk_ip_address(hc["primary-ip-address"], f"{p}.primary-ip-address")
            if "primary-prefix-length" in hc:
                self.chk_uint(hc["primary-prefix-length"], 0, 128, f"{p}.primary-prefix-length")
            if "default-gateway" in hc:
                self.chk_ip_address(hc["default-gateway"], f"{p}.default-gateway")
            if "associated-subnet-id" in hc:
                self.chk_subnet_ref(hc["associated-subnet-id"], f"{p}.associated-subnet-id")

        # vrf
        seen_vrf: set[str] = set()
        for i, vrf in enumerate(_list(l3.get("vrf"))):
            name = vrf.get("name")
            p = f"layer3-layer.vrf[{name if name is not None else i}]"
            if not isinstance(name, str) or not 1 <= len(name) <= 32 or not RE_NAME.match(name):
                self.err(f"{p}: 'name' must be 1..32 characters of [a-zA-Z0-9_.-]")
            elif name in seen_vrf:
                self.err(f"{p}: duplicate name {name!r}")
            seen_vrf.add(str(name))
            for af in _list(vrf.get("address-family")):
                self.chk_enum(af, UNICAST_AF, f"{p}.address-family[]")
            for k in ("route-target-import", "route-target-export"):
                for rt_ in _list(vrf.get(k)):
                    self.chk_pattern(str(rt_), RE_RD_RT, f"{p}.{k}[]")
            seen_vd: set[str] = set()
            for j, vd in enumerate(_list(vrf.get("device"))):
                vdid = vd.get("device-id")
                vp = f"{p}.device[{vdid if vdid is not None else j}]"
                if not vdid:
                    self.err(f"{vp}: missing required key 'device-id'")
                    continue
                if vdid in seen_vd:
                    self.err(f"{vp}: duplicate device-id {vdid!r}")
                seen_vd.add(vdid)
                self.chk_device_ref(vdid, f"{vp}.device-id")
                if "rd" in vd:          # optional: required on L3VPN PEs (checked by the generator), absent on SD-WAN edges
                    self.chk_pattern(str(vd["rd"]), RE_RD_RT, f"{vp}.rd")

        # static-route
        seen_rt: set[tuple] = set()
        seen_seq: set[tuple] = set()
        for i, rt in enumerate(_list(l3.get("static-route"))):
            p = f"layer3-layer.static-route[{i}]"
            dst = rt.get("destination-prefix")
            nh  = rt.get("next-hop")
            if not dst or not nh:
                self.err(f"{p}: missing required key 'destination-prefix' or 'next-hop'")
            else:
                key = (rt.get("device-id"), dst, nh)
                if key in seen_rt:
                    self.err(f"{p}: duplicate key ({rt.get('device-id')}, {dst}, {nh})")
                seen_rt.add(key)
                self.chk_ip_prefix(dst, f"{p}.destination-prefix")
                if nh != "blackhole":       # discard route
                    self.chk_ip_address(nh, f"{p}.next-hop")
            if "device-id" in rt:
                self.chk_device_ref(rt["device-id"], f"{p}.device-id")
            if "sequence" in rt:
                sq = rt["sequence"]
                if not isinstance(sq, int) or isinstance(sq, bool) or not 0 <= sq <= 4294967295:
                    self.err(f"{p}.sequence: {sq!r} is not a uint32")
                elif (rt.get("device-id"), sq) in seen_seq:
                    self.err(f"{p}.sequence: {sq} is used twice on {rt.get('device-id')}")
                else:
                    seen_seq.add((rt.get("device-id"), sq))
            if "reachability" in rt:
                self.chk_reachability(rt, f"{p}.reachability")

        # first-hop-redundancy
        seen_fhr: set[tuple] = set()
        for i, fhr in enumerate(_list(l3.get("first-hop-redundancy"))):
            p   = f"layer3-layer.first-hop-redundancy[{i}]"
            did  = fhr.get("device-id")
            ifid = fhr.get("interface-id")
            gid  = fhr.get("group-id")
            if did is None or ifid is None or gid is None:
                self.err(f"{p}: missing required key device-id/interface-id/group-id")
            else:
                key = (did, ifid, gid)
                if key in seen_fhr:
                    self.err(f"{p}: duplicate key ({did}, {ifid}, {gid})")
                seen_fhr.add(key)
                p = f"layer3-layer.first-hop-redundancy[{did},{ifid},{gid}]"
                if self.chk_device_ref(did, f"{p}.device-id"):
                    self.chk_iface_ref(did, ifid, f"{p}.interface-id")
                self.chk_uint(gid, 0, 4095, f"{p}.group-id")
            if "protocol" in fhr:
                self.chk_enum(fhr["protocol"], FHR_PROTO, f"{p}.protocol")
            if "virtual-ip-address" in fhr:
                self.chk_ip_address(fhr["virtual-ip-address"], f"{p}.virtual-ip-address")
            if "priority" in fhr:
                self.chk_uint(fhr["priority"], 0, 255, f"{p}.priority")
            if "preempt-delay" in fhr:
                self.chk_uint(fhr["preempt-delay"], 0, 3600, f"{p}.preempt-delay")

        # route-policy
        seen_rp: set[str] = set()
        for i, rp in enumerate(_list(l3.get("route-policy"))):
            p    = f"layer3-layer.route-policy[{i}]"
            name = rp.get("name")
            if not name:
                self.err(f"{p}: missing required key 'name'")
            else:
                if name in seen_rp:
                    self.err(f"{p}: duplicate name {name!r}")
                seen_rp.add(name)
                p = f"layer3-layer.route-policy[{name}]"
            seen_seqs: set[int] = set()
            for j, stmt in enumerate(_list(rp.get("statement"))):
                sp  = f"{p}.statement[{j}]"
                seq = stmt.get("sequence")
                if seq is None:
                    self.err(f"{sp}: missing required key 'sequence'")
                else:
                    if seq in seen_seqs:
                        self.err(f"{sp}: duplicate sequence {seq}")
                    seen_seqs.add(seq)
                if "action" in stmt:
                    self.chk_enum(stmt["action"], RT_ACTION, f"{sp}.action")
                if "match-prefix" in stmt:
                    self.chk_ip_prefix(stmt["match-prefix"], f"{sp}.match-prefix")

        # routing-config
        seen_rc: set[str] = set()
        for i, rc in enumerate(_list(l3.get("routing-config"))):
            p   = f"layer3-layer.routing-config[{i}]"
            did = rc.get("device-id")
            if not did:
                self.err(f"{p}: missing required key 'device-id'")
            else:
                if did in seen_rc:
                    self.err(f"{p}: duplicate device-id {did!r}")
                seen_rc.add(did)
                p = f"layer3-layer.routing-config[{did}]"
                self.chk_device_ref(did, f"{p}.device-id")
            if "router-id" in rc:
                self.chk_ip_address(rc["router-id"], f"{p}.router-id")

            bgp = _dict(rc.get("bgp"))
            if bgp:
                if "local-asn" not in bgp:
                    self.err(f"{p}.bgp: missing mandatory leaf 'local-asn'")
                pg_names = {pg["name"] for pg in _list(bgp.get("peer-group")) if pg.get("name")}
                for j, pg in enumerate(_list(bgp.get("peer-group"))):
                    pgp = f"{p}.bgp.peer-group[{j}]"
                    self.chk_bgp_session(pg, pgp)
                    for leaf in ("import-policy", "export-policy"):
                        if leaf in pg:
                            self.chk_policy_ref(pg[leaf], f"{pgp}.{leaf}")
                for j, nb in enumerate(_list(bgp.get("neighbor"))):
                    np_ = f"{p}.bgp.neighbor[{j}]"
                    nbaddr = nb.get("neighbor-address")
                    if not nbaddr:
                        self.err(f"{np_}: missing required key 'neighbor-address'")
                    else:
                        self.chk_ip_address(nbaddr, f"{np_}.neighbor-address")
                        np_ = f"{p}.bgp.neighbor[{nbaddr}]"
                    self.chk_bgp_session(nb, np_)
                    if "peer-group" in nb and nb["peer-group"] not in pg_names:
                        self.err(f"{np_}.peer-group: leafref to unknown peer-group {nb['peer-group']!r}")
                    for leaf in ("import-policy", "export-policy"):
                        if leaf in nb:
                            self.chk_policy_ref(nb[leaf], f"{np_}.{leaf}")
                    for af in _list(nb.get("address-family")):
                        self.chk_enum(af, BGP_AF, f"{np_}.address-family[]")
                    if "route-reflector-client" in nb and not isinstance(nb["route-reflector-client"], bool):
                        self.err(f"{np_}.route-reflector-client: expected boolean")
                seen_bv: set[str] = set()
                for j, bv in enumerate(_list(bgp.get("vrf"))):
                    vname = bv.get("vrf")
                    bvp = f"{p}.bgp.vrf[{vname if vname is not None else j}]"
                    if vname is None:
                        self.err(f"{bvp}: missing required key 'vrf'")
                        continue
                    if vname in seen_bv:
                        self.err(f"{bvp}: duplicate vrf {vname!r}")
                    seen_bv.add(vname)
                    if vname not in self.vrf_names:
                        self.err(f"{bvp}.vrf: leafref to unknown vrf {vname!r}")
                    for af in _list(bv.get("address-family")):
                        self.chk_enum(af, UNICAST_AF, f"{bvp}.address-family[]")
                for kind in ("network", "aggregate"):     # 経路の広告 (IPv4)
                    seen_px: set[str] = set()
                    for j, x in enumerate(_list(bgp.get(kind))):
                        x = _dict(x)
                        px = x.get("prefix")
                        q = f"{p}.bgp.{kind}[{px if px else j}]"
                        if not px:
                            self.err(f"{q}: missing required key 'prefix'")
                            continue
                        if str(px) in seen_px:
                            self.err(f"{q}: duplicate prefix")
                        seen_px.add(str(px))
                        try:
                            net = ipaddress.ip_network(str(px))
                        except ValueError:
                            self.err(f"{q}.prefix: {px!r} is not a network prefix (host bits must be zero)")
                            continue
                        # IPv4 と IPv6 (IPv6 の組み立ての部品が無いツールは、そのツールの側で明示する)
                        if "summary-only" in x and (kind != "aggregate" or not isinstance(x["summary-only"], bool)):
                            self.err(f"{q}.summary-only: expected boolean (aggregate only)")

            ospf = _dict(rc.get("ospf"))
            if ospf:
                if "passive-default" in ospf:
                    self.chk_bool(ospf["passive-default"], f"{p}.ospf.passive-default")
                for j, area in enumerate(_list(ospf.get("area"))):
                    ap = f"{p}.ospf.area[{j}]"
                    if "area-id" not in area:
                        self.err(f"{ap}: missing required key 'area-id'")
                    if "area-type" in area:
                        self.chk_enum(area["area-type"], OSPF_AREA_T, f"{ap}.area-type")

            if "ospfv3" in rc:
                v3 = _dict(rc.get("ospfv3"))
                if "passive-default" in v3:
                    self.chk_bool(v3["passive-default"], f"{p}.ospfv3.passive-default")
                seen_a: set[str] = set()
                for j, area in enumerate(_list(v3.get("area"))):
                    aid = _dict(area).get("area-id")
                    if aid is None:
                        self.err(f"{p}.ospfv3.area[{j}]: missing required key 'area-id'")
                    elif str(aid) in seen_a:
                        self.err(f"{p}.ospfv3.area[{j}]: duplicate area-id {aid!r}")
                    seen_a.add(str(aid))

            if "isis" in rc:
                isis = _dict(rc.get("isis"))
                if "net" not in isis:
                    self.err(f"{p}.isis: missing mandatory leaf 'net'")
                else:
                    self.chk_pattern(str(isis["net"]), RE_ISIS_NET, f"{p}.isis.net")
                if "tag" in isis:
                    self.chk_pattern(str(isis["tag"]), RE_DEVICE_ID, f"{p}.isis.tag")
                if "is-type" in isis:
                    self.chk_enum(isis["is-type"], ISIS_TYPE, f"{p}.isis.is-type")
                for af in _list(isis.get("address-family")):
                    self.chk_enum(af, UNICAST_AF, f"{p}.isis.address-family[]")

            if "srv6" in rc:   # iida-network-srv6 (augment of routing-config)
                self._validate_srv6(_dict(rc.get("srv6")), f"{p}.srv6")

            for j, rd in enumerate(_list(rc.get("redistribution"))):
                rdp = f"{p}.redistribution[{j}]"
                if "source-protocol" not in rd or "destination-protocol" not in rd:
                    self.err(f"{rdp}: missing required keys source-protocol/destination-protocol")
                else:
                    self.chk_enum(rd["source-protocol"],      REDIST_SRC, f"{rdp}.source-protocol")
                    self.chk_enum(rd["destination-protocol"], REDIST_DST, f"{rdp}.destination-protocol")
                if "route-policy" in rd:
                    self.chk_policy_ref(rd["route-policy"], f"{rdp}.route-policy")
                if "ipv6-route-policy" in rd:
                    self.chk_policy_ref(rd["ipv6-route-policy"], f"{rdp}.ipv6-route-policy")
                afs = _list(rd.get("address-family"))
                for af in afs:
                    self.chk_enum(af, UNICAST_AF, f"{rdp}.address-family[]")
                if "ipv6-unicast" in afs:
                    if rd.get("destination-protocol") != "bgp" or rd.get("source-protocol") not in ("connected", "static"):
                        self.err(f"{rdp}.address-family: ipv6-unicast needs destination-protocol bgp and source-protocol connected or static")
                elif "ipv6-route-policy" in rd:
                    self.err(f"{rdp}.ipv6-route-policy: needs address-family ipv6-unicast")

    # ── mirror, MTU, multicast, static ARP, max-metric, out-of-band servers (2026-12-30) ──

    def _validate_small_leaves(self, nm: dict) -> None:
        phys, l2, l3 = (_dict(nm.get(k)) for k in ("physical-layer", "layer2-layer", "layer3-layer"))
        for dev in _list(phys.get("device")):
            did = dev.get("device-id")
            p = f"physical-layer.device[{did}]"
            if "system-mtu-bytes" in dev:
                self.chk_uint(dev["system-mtu-bytes"], 1500, 9216, f"{p}.system-mtu-bytes")
            for x in _list(dev.get("interface")):
                if "mtu-bytes" in x:
                    self.chk_uint(x["mtu-bytes"], 1500, 9216, f"{p}.interface[{x.get('interface-id')}].mtu-bytes")
            seen, dests = set(), {}
            for m in _list(dev.get("mirror-session")):
                sid, q = m.get("session-id"), f"{p}.mirror-session[{m.get('session-id')}]"
                self.chk_uint(sid, 1, 66, f"{q}.session-id")
                if sid in seen:
                    self.err(f"{q}: duplicate session-id {sid}")
                seen.add(sid)
                dst, srcs = m.get("destination-interface"), [_dict(x) for x in _list(m.get("source"))]
                if not dst:
                    self.err(f"{q}: missing mandatory leaf 'destination-interface'")
                else:
                    self.chk_iface_ref(did, dst, f"{q}.destination-interface")
                    if dst in dests:
                        self.err(f"{q}.destination-interface: {dst} is already the destination of session {dests[dst]}")
                    dests[dst] = sid
                if not srcs:
                    self.err(f"{q}: needs at least one source")
                names = [x.get("interface-id") for x in srcs]
                for x in srcs:
                    self.chk_iface_ref(did, x.get("interface-id"), f"{q}.source[{x.get('interface-id')}].interface-id")
                    if "direction" in x:
                        self.chk_enum(x["direction"], {"rx", "tx", "both"}, f"{q}.source[{x.get('interface-id')}].direction")
                if len(names) != len(set(names)):
                    self.err(f"{q}.source: duplicate interface-id")
                if dst in names:
                    self.err(f"{q}: {dst} is both a source and the destination")
        snoop = _dict(l2.get("multicast-snooping"))
        if "mld-snooping" in snoop:
            self.chk_bool(snoop["mld-snooping"], "layer2-layer.multicast-snooping.mld-snooping")
        seen = set()
        for x in _list(snoop.get("igmp-querier")):
            k = (x.get("device-id"), x.get("vlan-id"))
            q = f"layer2-layer.multicast-snooping.igmp-querier[{k[0]},{k[1]}]"
            self.chk_device_ref(k[0], f"{q}.device-id")
            self.chk_vlan_ref(k[1], f"{q}.vlan-id")
            if k in seen:
                self.err(f"{q}: duplicate entry")
            seen.add(k)
            self.chk_ipv4(x.get("source-address"), f"{q}.source-address")
        mdev = {r.get("device-id") for r in _list(l3.get("routing-config")) if "multicast" in _dict(r)}
        for x in _list(l3.get("layer3-interface-config")):
            did, ifid = x.get("device-id"), str(x.get("interface-id") or "")
            p = f"layer3-layer.layer3-interface-config[{did},{ifid}]"
            if "encapsulation-vlan-id" in x:
                self.chk_uint(x["encapsulation-vlan-id"], 1, 4094, f"{p}.encapsulation-vlan-id")
                if "." not in ifid:
                    self.err(f"{p}.encapsulation-vlan-id: only for a subinterface (interface-id like GigabitEthernet1/0/1.10)")
            mc = _dict(x.get("multicast"))
            if "pim-sparse-mode" in mc:
                self.chk_bool(mc["pim-sparse-mode"], f"{p}.multicast.pim-sparse-mode")
                if mc["pim-sparse-mode"] is True and did not in mdev:
                    self.err(f"{p}.multicast.pim-sparse-mode: needs routing-config[{did}]/multicast on the device")
            if "igmp-version" in mc:
                self.chk_uint(mc["igmp-version"], 1, 3, f"{p}.multicast.igmp-version")
        seen = set()
        for x in _list(l3.get("static-arp")):
            k = (x.get("device-id"), x.get("ip-address"))
            q = f"layer3-layer.static-arp[{k[0]},{k[1]}]"
            self.chk_device_ref(k[0], f"{q}.device-id")
            self.chk_ipv4(k[1], f"{q}.ip-address")
            if not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", str(x.get("mac-address") or "")):
                self.err(f"{q}.mac-address: write it like 00:50:56:00:00:01")
            if k in seen:
                self.err(f"{q}: duplicate entry")
            seen.add(k)
        for r in map(_dict, _list(l3.get("routing-config"))):
            p = f"layer3-layer.routing-config[{r.get('device-id')}]"
            mm = _dict(r.get("ospf")).get("max-metric")
            if mm is not None and not isinstance(mm, dict):
                self.err(f"{p}.ospf.max-metric: must be a mapping (write {{}} for always)")
            elif mm and "on-startup-seconds" in mm:
                self.chk_uint(mm["on-startup-seconds"], 5, 86400, f"{p}.ospf.max-metric.on-startup-seconds")
            for x in _list(_dict(r.get("multicast")).get("rendezvous-point")):
                self.chk_ipv4(_dict(x).get("address"), f"{p}.multicast.rendezvous-point.address")
        self._validate_out_of_band(nm)

    def _validate_out_of_band(self, nm: dict) -> None:
        """via-out-of-band is a boolean, and a device that uses such a server needs its out-of-band management port."""
        mgmt, svc = _dict(nm.get("management")), _dict(nm.get("services"))

        def walk(x: Any, p: str) -> bool:
            hit = False
            if isinstance(x, list):
                return any([walk(y, f"{p}[{i}]") for i, y in enumerate(x)])
            if isinstance(x, dict):
                if "via-out-of-band" in x:
                    self.chk_bool(x["via-out-of-band"], f"{p}.via-out-of-band")
                    hit = x["via-out-of-band"] is True
                return any([walk(y, f"{p}.{k}") for k, y in x.items()]) or hit
            return False
        kinds = ("ntp", "syslog", "dns", "snmp")
        shared = {k: walk(svc.get(k), f"services.{k}") for k in kinds}
        shared["access"] = walk(mgmt.get("access"), "management.access")
        own = {}
        for ds in map(_dict, _list(svc.get("device-services"))):
            for k in kinds:
                if k in ds:
                    own[ds.get("device-id"), k] = walk(ds[k], f"services.device-services[{ds.get('device-id')}].{k}")
        oob = set()
        for dm in map(_dict, _list(mgmt.get("device-management"))):
            if "access" in dm:
                own[dm.get("device-id"), "access"] = walk(dm["access"], f"management.device-management[{dm.get('device-id')}].access")
            if _dict(dm.get("out-of-band")).get("enabled") is True:
                oob.add(dm.get("device-id"))
        for dev in _list(_dict(nm.get("physical-layer")).get("device")):
            did = dev.get("device-id")
            if dev.get("device-type") not in ("router", "switch", "firewall") or did in oob or dev.get("managed") is False:
                continue
            for k, v in shared.items():
                if own.get((did, k), v):
                    self.err(f"management.device-management[{did}].out-of-band: {k} uses a server with via-out-of-band, "
                             "but the device has no out-of-band management port (enabled: true)")

    def chk_ipv4(self, val: Any, path: str) -> None:
        try:
            ipaddress.IPv4Address(str(val))
        except ValueError:
            self.err(f"{path}: {val!r} is not an IPv4 address")

    # ── management ────────────────────────────────────────────────────────────

    def _validate_mgmt(self, mgmt: dict) -> None:
        if "management-vlan" in mgmt:
            self.chk_vlan_ref(mgmt["management-vlan"], "management.management-vlan")

        seen_dm: set[str] = set()
        if "access" in mgmt:
            self._validate_access(_dict(mgmt.get("access")), "management.access")
        if "baseline" in mgmt:
            self._validate_baseline(_dict(mgmt.get("baseline")), "management.baseline")
        for i, dm in enumerate(_list(mgmt.get("device-management"))):
            p   = f"management.device-management[{i}]"
            did = dm.get("device-id")
            if not did:
                self.err(f"{p}: missing required key 'device-id'")
            else:
                if did in seen_dm:
                    self.err(f"{p}: duplicate device-id {did!r}")
                seen_dm.add(did)
                p = f"management.device-management[{did}]"
                self.chk_device_ref(did, f"{p}.device-id")
            if "access" in dm:
                self._validate_access(_dict(dm.get("access")), f"{p}.access")
            if "baseline" in dm:
                self._validate_baseline(_dict(dm.get("baseline")), f"{p}.baseline")
            if "management-ip-address" in dm:
                self.chk_ip_address(dm["management-ip-address"], f"{p}.management-ip-address")
            if "management-prefix-length" in dm:
                self.chk_uint(dm["management-prefix-length"], 0, 128, f"{p}.management-prefix-length")
            if "management-gateway" in dm:
                self.chk_ip_address(dm["management-gateway"], f"{p}.management-gateway")
            if "management-loopback" in dm:
                self.chk_ip_prefix(dm["management-loopback"], f"{p}.management-loopback")
            if "in-band-interface-id" in dm and did in self.device_ids:
                self.chk_iface_ref(did, dm["in-band-interface-id"], f"{p}.in-band-interface-id")
            oob = _dict(dm.get("out-of-band"))
            if oob.get("enabled"):
                if "ip-address" in oob:
                    self.chk_ip_address(oob["ip-address"], f"{p}.out-of-band.ip-address")
                if "prefix-length" in oob:
                    self.chk_uint(oob["prefix-length"], 0, 128, f"{p}.out-of-band.prefix-length")
                if "interface-id" in oob and did in self.device_ids:
                    self.chk_iface_ref(did, oob["interface-id"], f"{p}.out-of-band.interface-id")
                if "gateway" in oob:
                    self.chk_ip_address(oob["gateway"], f"{p}.out-of-band.gateway")

    # ── services ──────────────────────────────────────────────────────────────

    def _validate_ntp(self, ntp: dict, p: str) -> None:
        seen: set[str] = set()
        for j, srv in enumerate(_list(ntp.get("server"))):
            sp = f"{p}.server[{j}]"
            addr = srv.get("address")
            if addr is None:
                self.err(f"{sp}: missing required key 'address'")
                continue
            self.chk_ip_address(addr, f"{sp}.address")
            if str(addr) in seen:
                self.err(f"{sp}: duplicate address {addr}")
            seen.add(str(addr))
            if "prefer" in srv and not isinstance(srv["prefer"], bool):
                self.err(f"{sp}.prefer: {srv['prefer']!r} is not a boolean")

    SYSLOG_SEVERITY = {"emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug"}

    ACL_TYPE     = {"ipv4", "ipv6", "mixed"}
    ACL_PROTOCOL = {"any", "ip", "tcp", "udp", "icmp", "icmpv6"}
    ACL_ACTION   = {"permit", "deny", "permit-log", "deny-log"}

    def _validate_nat_instances(self, nat: dict, nm: dict) -> None:
        """iida-network-nat: nat/nat-instance の pool・static-entry・dynamic-rule。"""
        l3 = {(str(x.get("device-id")), str(x.get("interface-id")))
              for x in _list(_dict(nm.get("layer3-layer")).get("layer3-interface-config"))}
        seen: set = set()
        for i, x in enumerate(_list(nat.get("nat-instance"))):
            did = x.get("device-id")
            p = f"nat.nat-instance[{did if did is not None else i}]"
            if did is None:
                self.err(f"{p}: missing key 'device-id'")
                continue
            if did in seen:
                self.err(f"{p}: duplicate device-id")
            seen.add(did)
            self.chk_device_ref(did, f"{p}.device-id")
            for name, key, need in (("pool", "name", ("start-address", "end-address")),
                                    ("static-entry", "inside-address", ("outside-address",)), ("dynamic-rule", "id", ())):
                keys: set = set()
                for j, e in enumerate(_list(x.get(name))):
                    ep = f"{p}.{name}[{e.get(key, j)}]"
                    for k in (key, *need):
                        if e.get(k) is None:
                            self.err(f"{ep}: missing required key {k!r}")
                        elif k.endswith("-address"):
                            self.chk_ip_address(e[k], f"{ep}.{k}")
                    if e.get(key) is not None and str(e[key]) in keys:
                        self.err(f"{ep}: duplicate {key}")
                    keys.add(str(e.get(key)))
            pools = {str(e.get("name")) for e in _list(x.get("pool"))}
            for e in _list(x.get("pool")):
                ep = f"{p}.pool[{e.get('name')}]"
                try:
                    a, b = (ipaddress.ip_address(str(e.get(k))) for k in ("start-address", "end-address"))
                except ValueError:
                    continue
                if a.version != b.version or a > b:
                    self.err(f"{ep}: start-address must not be after end-address (same IP version)")
                    continue
                if e.get("prefix-length") is not None:
                    self.chk_uint(e["prefix-length"], 1, a.max_prefixlen, f"{ep}.prefix-length")
                    if isinstance(e["prefix-length"], int) and 1 <= e["prefix-length"] <= a.max_prefixlen \
                            and b not in ipaddress.ip_network(f"{a}/{e['prefix-length']}", strict=False):
                        self.err(f"{ep}.prefix-length: {a} and {b} are not in the same /{e['prefix-length']} network")
            for r in _list(x.get("dynamic-rule")):
                rp = f"{p}.dynamic-rule[{r.get('id')}]"
                if r.get("id") is not None:
                    self.chk_uint(r["id"], 0, 4294967295, f"{rp}.id")
                if "overload" in r:
                    self.chk_bool(r["overload"], f"{rp}.overload")
                if r.get("pool-name") is not None and str(r["pool-name"]) not in pools:
                    self.err(f"{rp}.pool-name: leafref to unknown pool {r['pool-name']!r}")
                if r.get("source-acl") is not None and str(r["source-acl"]) not in self.acl_names:
                    self.err(f"{rp}.source-acl: leafref to unknown acl-set {r['source-acl']!r}")
                oif = r.get("outside-interface")
                if oif is not None:
                    self.chk_pattern(str(oif), RE_IF_ID, f"{rp}.outside-interface")
                    if r.get("pool-name") is not None:
                        self.err(f"{rp}: write pool-name or outside-interface, not both (when)")
                    if r.get("overload") is not True:
                        self.err(f"{rp}.outside-interface: needs overload: true (must)")
                    if (str(did), str(oif)) not in l3:
                        self.err(f"{rp}.outside-interface: {oif} is not in layer3-interface-config of {did}")

    def _validate_acl(self, acl: dict) -> None:
        """iida-network-acl: acl/acl-set と acl-entry。"""
        seen: set[str] = set()
        for i, a in enumerate(_list(acl.get("acl-set"))):
            name = a.get("name")
            p = f"acl.acl-set[{name if name is not None else i}]"
            if not isinstance(name, str) or not 1 <= len(name) <= 64:
                self.err(f"{p}: 'name' must be a string of 1..64 characters")
            elif name in seen:
                self.err(f"{p}: duplicate name {name!r}")
            seen.add(str(name))
            # 形の誤り (entry に平らに書いたなど) を黙って通さない (2026-12-21、configbrain の品質ゲート G4)
            self.chk_keys(a, {"name", "type", "description", "acl-entry", "design-note"}, p)
            if "type" in a:
                self.chk_enum(a["type"], self.ACL_TYPE, f"{p}.type")
            seqs: set[int] = set()
            for j, e in enumerate(_list(a.get("acl-entry"))):
                ep = f"{p}.acl-entry[{j}]"
                self.chk_keys(e, {"sequence", "description", "match", "action", "design-note"}, ep)
                self.chk_keys(_dict(e.get("match")), {"protocol", "source-address", "destination-address",
                                                      "source-port", "destination-port"}, f"{ep}.match")
                if "sequence" not in e:
                    self.err(f"{ep}: missing required key 'sequence'")
                else:
                    self.chk_uint(e["sequence"], 0, 4294967295, f"{ep}.sequence")
                    if e["sequence"] in seqs:
                        self.err(f"{ep}: duplicate sequence {e['sequence']}")
                    seqs.add(e["sequence"])
                if "action" not in e:
                    self.err(f"{ep}: missing required key 'action'")
                else:
                    self.chk_enum(e["action"], self.ACL_ACTION, f"{ep}.action")
                m = _dict(e.get("match"))
                proto = m.get("protocol", "any")
                self.chk_enum(proto, self.ACL_PROTOCOL, f"{ep}.match.protocol")
                for k in ("source-address", "destination-address"):
                    if k in m:
                        self.chk_ip_prefix(m[k], f"{ep}.match.{k}")
                for k in ("source-port", "destination-port"):
                    if k in m:
                        self.chk_uint(m[k], 0, 65535, f"{ep}.match.{k}")
                        if proto not in ("tcp", "udp"):
                            self.warn(f"{ep}.match.{k}: port is meaningful only for protocol tcp / udp (got {proto!r})")

    SEC_ADDR_TYPE = {"subnet", "range", "fqdn"}
    SEC_PROTOCOL = {"tcp", "udp", "icmp"}
    SEC_ACTION = {"allow", "deny"}
    RE_SEC_NAME = re.compile(r"^[a-zA-Z0-9_.-]{1,63}$")
    RE_SEC_PORT = re.compile(r"^([0-9]{1,5})(?:-([0-9]{1,5}))?$")
    RE_FQDN = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9*]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\.?$")

    def _sec_names(self, items: list, p: str, kind: str) -> set[str]:
        """名前の形・重なり・予約語 any。名前の集合を返す。"""
        seen: set[str] = set()
        for i, x in enumerate(items):
            name = _dict(x).get("name")
            ip = f"{p}.{kind}[{name if name is not None else i}]"
            if not isinstance(name, str) or not self.RE_SEC_NAME.match(name):
                self.err(f"{ip}: 'name' must match [a-zA-Z0-9_.-]{{1,63}}")
                continue
            if name.lower() == "any":
                self.err(f"{ip}: 'any' is reserved (it means all in a rule)")
            if name in seen:
                self.err(f"{ip}: duplicate name {name!r}")
            seen.add(name)
        return seen

    def _validate_evpn(self, ev: dict) -> None:
        """iida-network-evpn: replication・vtep (device-id)・l2vni (vlan-id・vni・evi・vrf・gateway)・l3vni・anycast-gateway-mac。"""
        p = "evpn-vxlan"
        if "replication" in ev:
            self.chk_enum(ev["replication"], {"ingress"}, f"{p}.replication")
        seen: set = set()
        for i, v in enumerate(_list(ev.get("vtep"))):
            did = v.get("device-id")
            q = f"{p}.vtep[{did if did else i}]"
            if not did:
                self.err(f"{q}: missing key 'device-id'")
                continue
            if did in seen:
                self.err(f"{q}: duplicate device-id")
            seen.add(did)
            self.chk_device_ref(did, q)
        seen_vlan: set = set()
        seen_vni: dict = {}
        seen_evi: dict = {}
        for i, x in enumerate(_list(ev.get("l2vni"))):
            vid = x.get("vlan-id")
            q = f"{p}.l2vni[{vid if vid is not None else i}]"
            if vid is None:
                self.err(f"{q}: missing key 'vlan-id'")
                continue
            if vid in seen_vlan:
                self.err(f"{q}: duplicate vlan-id")
            seen_vlan.add(vid)
            self.chk_vlan_ref(vid, f"{q}.vlan-id")
            if x.get("vni") is None:
                self.err(f"{q}: 'vni' is mandatory")
            else:
                self.chk_uint(x["vni"], 1, 16777215, f"{q}.vni")
                if x["vni"] in seen_vni:
                    self.err(f"{q}.vni: {x['vni']} is also used by vlan {seen_vni[x['vni']]}")
                seen_vni.setdefault(x["vni"], vid)
            evi = x.get("evi", vid)
            if "evi" in x:
                self.chk_uint(x["evi"], 1, 65535, f"{q}.evi")
            if evi in seen_evi:
                self.err(f"{q}.evi: {evi} is also used by vlan {seen_evi[evi]}")
            seen_evi.setdefault(evi, vid)
        # 対称 IRB (2026-12-19): l3vni (VRF・L3 VNI・コアの VLAN)、l2vni の vrf・gateway、anycast-gateway-mac
        l3: dict = {}
        for i, x in enumerate(_list(ev.get("l3vni"))):
            vrf = x.get("vrf")
            q = f"{p}.l3vni[{vrf if vrf else i}]"
            if not vrf:
                self.err(f"{q}: missing key 'vrf'")
                continue
            if vrf in l3:
                self.err(f"{q}: duplicate vrf")
            l3[vrf] = x
            if str(vrf) not in self.vrf_names:
                self.err(f"{q}.vrf: VRF {vrf!r} is not defined in layer3-layer.vrf")
            if x.get("vni") is None:
                self.err(f"{q}: 'vni' is mandatory")
            else:
                self.chk_uint(x["vni"], 1, 16777215, f"{q}.vni")
                if x["vni"] in seen_vni:
                    self.err(f"{q}.vni: {x['vni']} is also used by l2vni vlan {seen_vni[x['vni']]}")
                seen_vni.setdefault(x["vni"], f"l3vni {vrf}")
            cv = x.get("vlan-id")
            if cv is None:
                self.err(f"{q}: 'vlan-id' is mandatory")
            else:
                self.chk_vlan_ref(cv, f"{q}.vlan-id")
                if cv in seen_vlan:
                    self.err(f"{q}.vlan-id: VLAN {cv} is also an l2vni (the core VLAN of an L3 VNI carries no hosts)")
                seen_vlan.add(cv)
        gw = False
        for x in _list(ev.get("l2vni")):
            vid = x.get("vlan-id")
            q = f"{p}.l2vni[{vid}]"
            if "gateway" in x:
                gw = True
                self.chk_ip_prefix(x["gateway"], f"{q}.gateway")
                if ":" in str(x["gateway"]):
                    self.err(f"{q}.gateway: only IPv4 is supported for now")
                if not x.get("vrf"):
                    self.err(f"{q}: 'gateway' requires 'vrf' (the gateway is in a tenant VRF)")
            if x.get("vrf") is not None:
                if x["vrf"] not in l3:
                    self.err(f"{q}.vrf: {x['vrf']!r} has no l3vni")
                if "gateway" not in x:
                    self.err(f"{q}: 'vrf' requires 'gateway'")
        mac = ev.get("anycast-gateway-mac")
        if mac is not None:
            if not re.match(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$", str(mac)):
                self.err(f"{p}.anycast-gateway-mac: {mac!r} is not a MAC address (xx:xx:xx:xx:xx:xx)")
            elif int(str(mac)[:2], 16) & 1:
                self.err(f"{p}.anycast-gateway-mac: {mac} is a multicast address")
        elif gw:
            self.err(f"{p}: 'anycast-gateway-mac' is required when an l2vni has a gateway")

    NUMBER_KINDS = {"vlan": 4094, "fhrp-group": 4095, "vni": 16777215, "asn": 4_294_967_295,
                    "router-id": None, "route-target": None, "rd": None}
    NUMBER_RULES = {"same-as-vlan": "fhrp-group", "vlan-offset": "vni", "loopback0": "router-id"}

    def _validate_number_plan(self, npl: dict, st: dict) -> None:
        """iida-network-number: one policy per kind, ranges inside the kind's limits and not overlapping,
        rules / scope / offset only for their kind, and the allocations (known kind, value in a range,
        known site, no duplicate key)."""
        pols: dict[str, dict] = {}
        for i, pol in enumerate(_list(npl.get("policy"))):
            if not isinstance(pol, dict):
                self.err(f"number-plan.policy[{i}]: expected a mapping")
                continue
            kind = pol.get("kind")
            p = f"number-plan.policy[{kind if kind is not None else i}]"
            if kind not in self.NUMBER_KINDS:
                self.err(f"{p}.kind: {kind!r} is not one of {sorted(self.NUMBER_KINDS)}")
                continue
            if kind in pols:
                self.err(f"{p}: duplicate kind (one policy per kind)")
            pols.setdefault(kind, pol)
            top = self.NUMBER_KINDS[kind]
            spans = []
            for j, r in enumerate(_list(pol.get("range"))):
                r = _dict(r)
                q = f"{p}.range[{r.get('from', j)}]"
                if top is None:
                    self.err(f"{q}: ranges are only for numeric kinds (vlan, fhrp-group, vni, asn)")
                    break
                a, b = r.get("from"), r.get("to")
                if not isinstance(a, int) or not isinstance(b, int):
                    self.err(f"{q}: 'from' and 'to' must be integers")
                    continue
                if not 0 <= a <= b <= top:
                    self.err(f"{q}: {a}..{b} is not a range within 0..{top}")
                    continue
                for a2, b2 in spans:
                    if a <= b2 and a2 <= b:
                        self.err(f"{q}: {a}..{b} overlaps {a2}..{b2}")
                spans.append((a, b))
            if "rule" in pol:
                self.chk_enum(pol["rule"], set(self.NUMBER_RULES), f"{p}.rule")
                if self.NUMBER_RULES.get(pol["rule"], kind) != kind:
                    self.err(f"{p}.rule: {pol['rule']!r} is only for kind {self.NUMBER_RULES[pol['rule']]!r}")
            if "offset" in pol:
                if pol.get("rule") != "vlan-offset":
                    self.err(f"{p}.offset: only with rule vlan-offset")
                else:
                    self.chk_uint(pol["offset"], 0, 16777215 - 4094, f"{p}.offset")
            elif pol.get("rule") == "vlan-offset":
                self.err(f"{p}: rule vlan-offset needs 'offset'")
            if "scope" in pol:
                if kind != "asn":
                    self.err(f"{p}.scope: only for kind asn")
                else:
                    self.chk_enum(pol["scope"], {"network", "site", "device"}, f"{p}.scope")
            if "ledger" in pol and not isinstance(pol["ledger"], bool):
                self.err(f"{p}.ledger: expected boolean")
            if "version" in pol:
                self.chk_uint(pol["version"], 1, 4_294_967_295, f"{p}.version")
        sites = {str(_dict(s).get("site-id")) for s in _list(st.get("site"))}
        top_ver = max([p.get("version") if isinstance(p.get("version"), int) else 1 for p in pols.values()] or [0])
        for s in _list(st.get("site")):      # 古い版のまま残す拠点 (configbrain の docs/number-policy/design.md 9 章)
            ver = next((x.get("value") for x in _list(_dict(s).get("parameter"))
                        if _dict(x).get("name") == "number-policy-version"), None)
            if ver is not None and (not str(ver).isdigit() or not 1 <= int(ver) <= top_ver):
                self.err(f"sites.site[{_dict(s).get('site-id')}].parameter[number-policy-version]: {ver!r} is not a version "
                         f"of the number policies (1..{top_ver})")
        seen: set[tuple] = set()
        for i, al in enumerate(_list(npl.get("allocation"))):
            al = _dict(al)
            kind, val = al.get("kind"), al.get("value")
            q = f"number-plan.allocation[{kind},{val}]"
            if kind not in self.NUMBER_KINDS:
                self.err(f"{q}.kind: {kind!r} is not one of {sorted(self.NUMBER_KINDS)}")
                continue
            if val in (None, ""):
                self.err(f"{q}: 'value' is mandatory")
                continue
            key = (kind, str(val), str(al.get("site") or ""))
            if key in seen:
                self.err(f"{q}: duplicate allocation")
            seen.add(key)
            if "site" in al and str(al["site"]) not in sites:
                self.err(f"{q}.site: unknown site {al['site']!r}")
            top = self.NUMBER_KINDS[kind]
            if top is not None:
                if not str(val).isdigit() or not 0 <= int(val) <= top:
                    self.err(f"{q}.value: {val!r} is not a number within 0..{top}")
                    continue
                rngs = [(_dict(r).get("from"), _dict(r).get("to")) for r in _list(_dict(pols.get(kind)).get("range"))]
                rngs = [(a, b) for a, b in rngs if isinstance(a, int) and isinstance(b, int)]
                if rngs and not any(a <= int(val) <= b for a, b in rngs):
                    self.err(f"{q}.value: {val} is outside the ranges of the {kind} policy")

    def _validate_address_plan(self, ap: dict, st: dict) -> None:
        """iida-network-address: policy (block-length, parts that fit in the block without overlapping,
        usages whose ranges fit in the part without overlapping, site types with at most one policy)
        and the 'address-block' parameter of the sites the policies apply to."""
        types = {str(_dict(t).get("type-id")) for t in _list(st.get("site-type"))}
        policy_of: dict[str, str] = {}                     # site type → its first policy (has a policy at all)
        policies_of: dict[str, list[str]] = {}             # site type → its policies (one per block parameter)
        bparam_of: dict[str, str] = {}                     # policy-id → block parameter
        family_of: dict[str, int] = {}                     # policy-id → 4 | 6
        block_len: dict[tuple[str, str], int] = {}
        parts_of_policy: dict[str, dict[str, dict]] = {}   # policy-id → part name → assign
        version_of: dict[str, int] = {}
        seen: set[str] = set()
        for i, pol in enumerate(_list(ap.get("policy"))):
            if not isinstance(pol, dict):
                self.err(f"address-plan.policy[{i}]: expected a mapping")
                continue
            pid = pol.get("policy-id")
            if pid in (None, ""):
                self.err(f"address-plan.policy[{i}]: missing required key 'policy-id'")
                continue
            pid = str(pid)
            p = f"address-plan.policy[{pid}]"
            self.chk_pattern(pid, RE_NAME, f"{p}.policy-id")
            if pid in seen:
                self.err(f"{p}: duplicate policy-id")
            seen.add(pid)
            if "version" in pol:
                self.chk_uint(pol["version"], 1, 4_294_967_295, f"{p}.version")
            version_of[str(pid)] = pol.get("version") if isinstance(pol.get("version"), int) else 1
            if "advertise" in pol:
                self.chk_enum(pol["advertise"], {"block"}, f"{p}.advertise")
            fam = 4
            if "address-family" in pol:
                self.chk_enum(pol["address-family"], {"ipv4", "ipv6"}, f"{p}.address-family")
                fam = 6 if pol["address-family"] == "ipv6" else 4
            mx = 32 if fam == 4 else 128
            bparam = str(pol.get("block-parameter") or ("address-block" if fam == 4 else "address-block-v6"))
            if "block-parameter" in pol:
                self.chk_pattern(bparam, RE_NAME, f"{p}.block-parameter")
            family_of[pid], bparam_of[pid] = fam, bparam
            bl = pol.get("block-length")
            if bl is None:
                self.err(f"{p}: 'block-length' is mandatory")
                continue
            self.chk_uint(bl, 8, mx, f"{p}.block-length")
            if not isinstance(bl, int) or not 8 <= bl <= mx:
                continue
            for t in _list(_dict(pol.get("applies-to")).get("site-type")):
                t = str(t)
                same = [x for x in policies_of.get(t, []) if bparam_of[x] == bparam]
                if t not in types:
                    self.err(f"{p}.applies-to.site-type: leafref to unknown site-type {t!r}")
                elif same:
                    self.err(f"{p}.applies-to.site-type: site-type {t!r} already has policy {same[0]!r} for {bparam!r}"
                             " (one policy per site type and block parameter)")
                else:
                    policy_of.setdefault(t, pid)
                    policies_of.setdefault(t, []).append(pid)
                    block_len[(t, bparam)] = bl
            if fam == 6 and pol.get("usage"):
                self.err(f"{p}.usage: usage (host ranges) is for IPv4 policies only")
            usages: dict[str, list] = {}
            for j, u in enumerate(_list(pol.get("usage"))):
                u = _dict(u)
                uid = u.get("usage-id")
                if uid in (None, ""):
                    self.err(f"{p}.usage[{j}]: missing required key 'usage-id'")
                    continue
                uid = str(uid)
                self.chk_pattern(uid, RE_NAME, f"{p}.usage[{uid}].usage-id")
                if uid in usages:
                    self.err(f"{p}.usage[{uid}]: duplicate usage-id")
                rs = []
                for k, r in enumerate(_list(u.get("range"))):
                    r = _dict(r)
                    q = f"{p}.usage[{uid}].range[{k}]"
                    if r.get("role") is None or r.get("from") is None or r.get("to") is None:
                        self.err(f"{q}: 'role', 'from' and 'to' are mandatory")
                        continue
                    self.chk_enum(r["role"], ADDR_ROLE, f"{q}.role")
                    self.chk_uint(r["from"], 0, 4_294_967_295, f"{q}.from")
                    self.chk_uint(r["to"], 0, 4_294_967_295, f"{q}.to")
                    if isinstance(r["from"], int) and isinstance(r["to"], int):
                        if r["from"] > r["to"]:
                            self.err(f"{q}: from {r['from']} is after to {r['to']}")
                            continue
                        for a, b, role in rs:
                            if r["from"] <= b and a <= r["to"]:
                                self.err(f"{q}: {r['from']}..{r['to']} overlaps {a}..{b} ({role})")
                        rs.append((r["from"], r["to"], r["role"]))
                usages[uid] = rs
                gw = u.get("gateway")
                if gw is not None:
                    q = f"{p}.usage[{uid}].gateway"
                    gw = _dict(gw)
                    if gw.get("role") is None:
                        self.err(f"{q}: 'role' is mandatory")
                    else:
                        self.chk_enum(gw["role"], {"network-device", "server"}, f"{q}.role")
                        n = gw.get("n", 1)
                        self.chk_uint(n, 1, 4_294_967_295, f"{q}.n")
                        size = sum(b - a + 1 for a, b, role in rs if role == gw["role"])
                        if isinstance(n, int) and n > size:
                            self.err(f"{q}.n: the {gw['role']} ranges hold {size} addresses, so there is no address {n}")
            spans: list[tuple[int, int, str]] = []
            names: set[str] = set()
            for j, pt in enumerate(_list(pol.get("part"))):
                pt = _dict(pt)
                name = pt.get("name")
                if name in (None, ""):
                    self.err(f"{p}.part[{j}]: missing required key 'name'")
                    continue
                name = str(name)
                q = f"{p}.part[{name}]"
                self.chk_pattern(name, RE_NAME, f"{q}.name")
                if name in names:
                    self.err(f"{q}: duplicate name")
                names.add(name)
                ln, pos = pt.get("length"), pt.get("position")
                if ln is None or pos is None:
                    self.err(f"{q}: 'length' and 'position' are mandatory")
                    continue
                self.chk_uint(ln, 8, mx, f"{q}.length")
                self.chk_uint(pos, 0, 4_294_967_295, f"{q}.position")
                if not (isinstance(ln, int) and isinstance(pos, int)):
                    continue
                if ln < bl:
                    self.err(f"{q}.length: /{ln} is shorter than the block (/{bl})")
                    continue
                if pos >= 2 ** (ln - bl):
                    self.err(f"{q}.position: {pos} is outside the block (a /{bl} has {2 ** (ln - bl)} subnets of /{ln})")
                    continue
                size = 2 ** (mx - ln)
                a = pos * size
                for x, y, other in spans:
                    if a < y and x < a + size:
                        self.err(f"{q}: overlaps part {other!r}")
                spans.append((a, a + size, name))
                if "usage" in pt:
                    uid = str(pt["usage"])
                    if uid not in usages:
                        self.err(f"{q}.usage: leafref to unknown usage {uid!r}")
                    else:
                        for x, y, role in usages[uid]:
                            if y >= size:
                                self.err(f"{q}.usage: range {x}..{y} ({role}) of usage {uid!r} does not fit in a /{ln} (offsets 0..{size - 1})")
                if "segment-length" in pt:
                    sl = pt["segment-length"]
                    self.chk_uint(sl, 8, mx, f"{q}.segment-length")
                    if isinstance(sl, int) and sl < ln:
                        self.err(f"{q}.segment-length: /{sl} is shorter than the part (/{ln})")
                    if "assign" in pt:
                        self.err(f"{q}.segment-length: a part with assign uses assign/length")
                if "assign" in pt:
                    self._chk_assign(_dict(pt["assign"]), ln, "usage" in pt, f"{q}.assign", mx)
                    parts_of_policy.setdefault(pid, {})[name] = _dict(pt["assign"])
                else:
                    parts_of_policy.setdefault(pid, {})[name] = {}
        self._chk_allocations(ap, st, policies_of, parts_of_policy, family_of)
        self._chk_adv_exceptions(ap, st, policy_of)
        known_vparams = {_version_param(b) for b in bparam_of.values()} | {"address-policy-version"}
        for s in _list(st.get("site")):
            s = _dict(s)
            t = str(s.get("site-type"))
            params = {str(_dict(x).get("name")): _dict(x).get("value") for x in _list(s.get("parameter"))}
            mine = {_version_param(bparam_of[pid]): pid for pid in policies_of.get(t, [])}
            for vname in sorted(known_vparams & set(params)):   # 古い版のまま残す拠点 (configbrain の docs/address-policy/design.md 9 章)
                ver = params[vname]
                vp = f"sites.site[{s.get('site-id')}].parameter[{vname}]"
                if vname not in mine:
                    self.err(f"{vp}: site type {t!r} has no address policy for this parameter")
                elif not str(ver).isdigit() or not 1 <= int(ver) <= version_of.get(mine[vname], 1):
                    self.err(f"{vp}: {ver!r} is not a version of policy {mine[vname]!r} (1..{version_of.get(mine[vname], 1)})")
            for pid in policies_of.get(t, []):
                bp = bparam_of[pid]
                blk = params.get(bp)
                if blk is None:
                    continue
                p = f"sites.site[{s.get('site-id')}].parameter[{bp}]"
                try:
                    net = ipaddress.ip_network(str(blk))
                except ValueError:
                    self.err(f"{p}: {blk!r} is not a network prefix (host bits must be zero)")
                    continue
                if net.version != family_of[pid]:
                    self.err(f"{p}: {blk} is not IPv{family_of[pid]} (policy {pid!r} is address-family ipv{family_of[pid]})")

    def _chk_assign(self, a: dict, part_len: int, has_usage: bool, q: str, mx: int = 32) -> None:
        """part/assign: rule (per device / link, length, by, role-offset, lower-side) or on-demand (lengths)."""
        kind = a.get("kind")
        if kind is None:
            self.err(f"{q}: 'kind' is mandatory")
            return
        self.chk_enum(kind, {"rule", "on-demand"}, f"{q}.kind")
        if has_usage:
            self.err(f"{q}: a part has either 'usage' or 'assign', not both")
        rule_only = ("per", "length", "by", "role-offset", "lower-side")
        if kind == "on-demand":
            for k in rule_only:
                if k in a:
                    self.err(f"{q}.{k}: only for kind rule")
            for j, ln in enumerate(_list(a.get("lengths"))):
                self.chk_uint(ln, 8, mx, f"{q}.lengths[{j}]")
                if isinstance(ln, int) and ln < part_len:
                    self.err(f"{q}.lengths[{j}]: /{ln} is shorter than the part (/{part_len})")
            return
        if "lengths" in a:
            self.err(f"{q}.lengths: only for kind on-demand")
        per = a.get("per")
        if per is None:
            self.err(f"{q}: 'per' is mandatory for kind rule")
        else:
            self.chk_enum(per, {"device", "link"}, f"{q}.per")
        ln = a.get("length")
        if ln is None:
            self.err(f"{q}: 'length' is mandatory for kind rule")
        else:
            self.chk_uint(ln, 8, mx, f"{q}.length")
            if isinstance(ln, int) and ln < part_len:
                self.err(f"{q}.length: /{ln} is shorter than the part (/{part_len})")
        if per != "device":
            for k in ("by", "role-offset"):
                if k in a:
                    self.err(f"{q}.{k}: only for per device")
        if per != "link" and "lower-side" in a:
            self.err(f"{q}.lower-side: only for per link")
        if "by" in a:
            self.chk_enum(a["by"], {"name-number"}, f"{q}.by")
        elif "role-offset" in a:
            self.err(f"{q}.role-offset: needs 'by'")
        seen: set[str] = set()
        size = 2 ** (mx - part_len) // 2 ** (mx - ln) if isinstance(ln, int) and part_len <= ln <= mx else None
        for j, r in enumerate(_list(a.get("role-offset"))):
            r = _dict(r)
            if not r.get("role") or r.get("offset") is None:
                self.err(f"{q}.role-offset[{j}]: 'role' and 'offset' are mandatory")
                continue
            if str(r["role"]) in seen:
                self.err(f"{q}.role-offset[{j}]: duplicate role {r['role']!r}")
            seen.add(str(r["role"]))
            self.chk_uint(r["offset"], 0, 4_294_967_295, f"{q}.role-offset[{j}].offset")
            if size is not None and isinstance(r["offset"], int) and r["offset"] >= size:
                self.err(f"{q}.role-offset[{j}].offset: {r['offset']} is outside the part ({size} subnets of /{ln})")

    def _chk_adv_exceptions(self, ap: dict, st: dict, policy_of: dict[str, str]) -> None:
        """address-plan/advertisement-exception: a network prefix, a known site with a policy, and known circuits in via.
        (Inside the block / the aggregate on every WAN exit are checked by configbrain's model check.)"""
        site_type = {str(_dict(x).get("site-id")): str(_dict(x).get("site-type")) for x in _list(st.get("site"))}
        circuits = {str(_dict(c).get("circuit-id")) for c in _list(st.get("circuit"))}
        seen: set[str] = set()
        for i, ex in enumerate(_list(ap.get("advertisement-exception"))):
            ex = _dict(ex)
            pre = ex.get("prefix")
            q = f"address-plan.advertisement-exception[{pre if pre else i}]"
            if not pre:
                self.err(f"{q}: missing required key 'prefix'")
                continue
            if str(pre) in seen:
                self.err(f"{q}: duplicate prefix")
            seen.add(str(pre))
            try:
                ipaddress.ip_network(str(pre))
            except ValueError:
                self.err(f"{q}.prefix: {pre!r} is not a network prefix (host bits must be zero)")
            sid = str(ex.get("site") or "")
            if not sid:
                self.err(f"{q}: 'site' is mandatory")
            elif sid not in site_type:
                self.err(f"{q}.site: leafref to unknown site {sid!r}")
            elif site_type[sid] not in policy_of:
                self.err(f"{q}.site: site {sid!r} (type {site_type[sid]!r}) has no address policy")
            via = [str(v) for v in _list(ex.get("via"))]
            if not via:
                self.err(f"{q}.via: at least one WAN circuit is required")
            for v in via:
                if v not in circuits:
                    self.err(f"{q}.via: leafref to unknown circuit {v!r}")

    def _chk_allocations(self, ap: dict, st: dict, policies_of: dict[str, list[str]], parts: dict[str, dict[str, dict]],
                         family_of: dict[str, int]) -> None:
        """address-plan/allocation: a network prefix, a known site one of whose policies of the same address family
        has the part, an on-demand part, an allowed length, and no overlap with another allocation."""
        site_type = {str(_dict(x).get("site-id")): str(_dict(x).get("site-type")) for x in _list(st.get("site"))}
        nets: list[tuple[Any, str]] = []
        seen: set[str] = set()
        for i, al in enumerate(_list(ap.get("allocation"))):
            al = _dict(al)
            pre = al.get("prefix")
            q = f"address-plan.allocation[{pre if pre else i}]"
            if not pre:
                self.err(f"{q}: missing required key 'prefix'")
                continue
            if str(pre) in seen:
                self.err(f"{q}: duplicate prefix")
            seen.add(str(pre))
            try:
                net = ipaddress.ip_network(str(pre))
            except ValueError:
                self.err(f"{q}.prefix: {pre!r} is not a network prefix (host bits must be zero)")
                continue
            for other, op in nets:
                if net.version == other.version and net.overlaps(other):
                    self.err(f"{q}.prefix: overlaps allocation {op}")
            nets.append((net, str(pre)))
            for k in ("site", "part"):
                if not al.get(k):
                    self.err(f"{q}: '{k}' is mandatory")
            sid = str(al.get("site") or "")
            if not sid or not al.get("part"):
                continue
            if sid not in site_type:
                self.err(f"{q}.site: leafref to unknown site {sid!r}")
                continue
            pids = policies_of.get(site_type[sid], [])
            if not pids:
                self.err(f"{q}.site: site {sid!r} (type {site_type[sid]!r}) has no address policy")
                continue
            part = str(al["part"])
            have = [x for x in pids if part in parts.get(x, {})]
            pid = next((x for x in have if family_of.get(x) == net.version), None)
            if pid is None:
                if have:
                    self.err(f"{q}.prefix: {pre} is IPv{net.version}, but part {part!r} is in "
                             + ", ".join(f"policy {x!r} (ipv{family_of.get(x)})" for x in have))
                else:
                    self.err(f"{q}.part: no policy of site type {site_type[sid]!r} has part {part!r}")
                continue
            a = parts[pid][part]
            if a.get("kind") != "on-demand":
                self.err(f"{q}.part: part {part!r} of policy {pid!r} is not on-demand (assign kind on-demand)")
                continue
            lengths = [x for x in _list(a.get("lengths")) if isinstance(x, int)]
            if lengths and net.prefixlen not in lengths:
                self.err(f"{q}.prefix: /{net.prefixlen} is not one of the lengths of part {part!r} ({', '.join(f'/{x}' for x in lengths)})")

    def _validate_security(self, sec: dict) -> None:
        """iida-network-security: zone・address・address-group・service・service-group・policy/rule。"""
        p = "security"
        zones = self._sec_names(_list(sec.get("zone")), p, "zone")
        addrs = self._sec_names(_list(sec.get("address")), p, "address")
        agrps = self._sec_names(_list(sec.get("address-group")), p, "address-group")
        svcs = self._sec_names(_list(sec.get("service")), p, "service")
        sgrps = self._sec_names(_list(sec.get("service-group")), p, "service-group")
        vips = self._sec_names(_list(sec.get("vip")), p, "vip")
        pools = self._sec_names(_list(sec.get("ip-pool")), p, "ip-pool")
        for both, what in ((addrs & agrps, "address and address-group"), (svcs & sgrps, "service and service-group"),
                           (vips & (addrs | agrps), "vip and address (one namespace)")):
            for n in sorted(both):
                self.err(f"{p}: {n!r} is both an {what} (a rule could not tell which)")
        in_zone: dict[tuple[str, str], str] = {}
        for z in _list(sec.get("zone")):
            zp = f"{p}.zone[{z.get('name')}]"
            for d in _list(z.get("device")):
                did = d.get("device-id")
                dp = f"{zp}.device[{did}]"
                if not self.chk_device_ref(did, f"{dp}.device-id"):
                    continue
                ifs = _list(d.get("interface"))
                if not ifs:
                    self.err(f"{dp}.interface: at least one interface is required (min-elements 1)")
                for ifid in ifs:
                    self.chk_iface_ref(did, ifid, f"{dp}.interface")
                    k = (str(did), str(ifid))
                    if k in in_zone and in_zone[k] != z.get("name"):
                        self.err(f"{dp}.interface: {ifid} is already in zone {in_zone[k]!r} (an interface is in one zone)")
                    in_zone[k] = str(z.get("name"))
        for a in _list(sec.get("address")):
            ap = f"{p}.address[{a.get('name')}]"
            t = a.get("type", "subnet")
            self.chk_enum(t, self.SEC_ADDR_TYPE, f"{ap}.type")
            need = {"subnet": ("prefix",), "range": ("start-ip", "end-ip"), "fqdn": ("fqdn",)}.get(t, ())
            for k in need:
                if k not in a:
                    self.err(f"{ap}: missing required key {k!r} (type {t})")
            for k in ("prefix", "start-ip", "end-ip", "fqdn"):
                if k in a and k not in need:
                    self.err(f"{ap}.{k}: only for type {'subnet' if k == 'prefix' else 'range' if k != 'fqdn' else 'fqdn'} (when)")
            if "prefix" in a:
                self.chk_ip_prefix(a["prefix"], f"{ap}.prefix")
                if ":" in str(a["prefix"]):
                    self.err(f"{ap}.prefix: IPv4 only (inet:ipv4-prefix)")
            for k in ("start-ip", "end-ip"):
                if k in a:
                    self.chk_ip_address(a[k], f"{ap}.{k}")
            if "start-ip" in a and "end-ip" in a:
                try:
                    if ipaddress.ip_address(str(a["start-ip"])) > ipaddress.ip_address(str(a["end-ip"])):
                        self.err(f"{ap}: start-ip is after end-ip")
                except ValueError:
                    pass
            if "fqdn" in a and not self.RE_FQDN.match(str(a["fqdn"])):
                self.err(f"{ap}.fqdn: not a domain name: {a['fqdn']!r}")
        for kind, groups, members in (("address-group", sec.get("address-group"), addrs),
                                      ("service-group", sec.get("service-group"), svcs)):
            for g in _list(groups):
                gp = f"{p}.{kind}[{g.get('name')}]"
                ms = _list(g.get("member"))
                if not ms:
                    self.err(f"{gp}.member: at least one member is required (min-elements 1)")
                for m in ms:
                    if m not in members:
                        self.err(f"{gp}.member: leafref to unknown {kind.split('-')[0]} {m!r}")
        for s in _list(sec.get("service")):
            sp = f"{p}.service[{s.get('name')}]"
            if "protocol" not in s:
                self.err(f"{sp}: missing required key 'protocol'")
                continue
            self.chk_enum(s["protocol"], self.SEC_PROTOCOL, f"{sp}.protocol")
            ports = _list(s.get("destination-port"))
            if s["protocol"] in ("tcp", "udp") and not ports:
                self.err(f"{sp}.destination-port: required for tcp / udp (min-elements 1)")
            if s["protocol"] == "icmp" and "destination-port" in s:
                self.err(f"{sp}.destination-port: only for tcp / udp (when)")
            for port in ports:
                m = self.RE_SEC_PORT.match(str(port))
                if not m or not all(0 < int(x) <= 65535 for x in m.groups() if x) or (m.group(2) and int(m.group(1)) > int(m.group(2))):
                    self.err(f"{sp}.destination-port: {port!r} is not a port (1..65535) or a range (low-high)")
        self._validate_nat(sec, p)
        a_names, s_names = addrs | agrps, svcs | sgrps
        seen_dev: set[str] = set()
        for pol in _list(sec.get("policy")):
            did = pol.get("device-id")
            pp = f"{p}.policy[{did}]"
            if not self.chk_device_ref(did, f"{pp}.device-id"):
                continue
            if did in seen_dev:
                self.err(f"{pp}: duplicate device-id {did!r}")
            seen_dev.add(did)
            seqs: set = set()
            for j, r in enumerate(_list(pol.get("rule"))):
                rp = f"{pp}.rule[{r.get('sequence', j)}]"
                if "sequence" not in r:
                    self.err(f"{rp}: missing required key 'sequence'")
                else:
                    self.chk_uint(r["sequence"], 1, 4294967294, f"{rp}.sequence")
                    if r["sequence"] in seqs:
                        self.err(f"{rp}: duplicate sequence {r['sequence']}")
                    seqs.add(r["sequence"])
                for k in ("name", "action"):
                    if k not in r:
                        self.err(f"{rp}: missing required key {k!r}")
                if "name" in r and not self.RE_SEC_NAME.match(str(r["name"])):
                    self.err(f"{rp}.name: must match [a-zA-Z0-9_.-]{{1,63}}")
                if "action" in r:
                    self.chk_enum(r["action"], self.SEC_ACTION, f"{rp}.action")
                for k in ("from-zone", "to-zone"):
                    zs = _list(r.get(k))
                    if not zs:
                        self.err(f"{rp}.{k}: at least one zone is required (min-elements 1)")
                    for z in zs:
                        if z not in zones:
                            self.err(f"{rp}.{k}: leafref to unknown zone {z!r}")
                        elif not any(x.get("name") == z and any(d.get("device-id") == did for d in _list(x.get("device")))
                                     for x in _list(sec.get("zone"))):
                            self.err(f"{rp}.{k}: zone {z!r} has no interface on {did}")
                for k, names, what in (("source", a_names, "address"), ("destination", a_names | vips, "address"),
                                       ("service", s_names, "service")):
                    xs = _list(r.get(k))
                    if not xs:
                        self.err(f"{rp}.{k}: at least one {what} (or any) is required (min-elements 1)")
                    for x in xs:
                        if x != "any" and x not in names:
                            self.err(f"{rp}.{k}: unknown {what} or {what}-group {x!r}")
                    if "any" in xs and len(xs) > 1:
                        self.warn(f"{rp}.{k}: 'any' together with other names (the others mean nothing)")
                for x in _list(r.get("source")):
                    if x in vips:
                        self.err(f"{rp}.source: {x!r} is a vip (a vip is only a destination)")
                for k in ("log", "nat"):
                    if k in r and not isinstance(r[k], bool):
                        self.err(f"{rp}.{k}: expected a boolean")
                if "ip-pool" in r:
                    if r.get("nat") is not True:
                        self.err(f"{rp}.ip-pool: only with nat: true (when)")
                    if r["ip-pool"] not in pools:
                        self.err(f"{rp}.ip-pool: leafref to unknown ip-pool {r['ip-pool']!r}")

    SEC_POOL_TYPE = {"overload", "one-to-one"}

    def _validate_nat(self, sec: dict, p: str) -> None:
        """security の vip (宛先 NAT・ポートの転送) と ip-pool (送信元 NAT のアドレス)。"""
        def span(s) -> int | None:
            m = self.RE_SEC_PORT.match(str(s))
            if not m or not all(0 < int(x) <= 65535 for x in m.groups() if x) or (m.group(2) and int(m.group(1)) > int(m.group(2))):
                return None
            return int(m.group(2) or m.group(1)) - int(m.group(1)) + 1
        for v in _list(sec.get("vip")):
            vp = f"{p}.vip[{v.get('name')}]"
            for k in ("external-ip", "mapped-ip", "external-interface"):
                if k not in v:
                    self.err(f"{vp}: missing required key {k!r}")
                elif k != "external-interface":
                    self.chk_ip_address(v[k], f"{vp}.{k}")
                    if ":" in str(v[k]):
                        self.err(f"{vp}.{k}: IPv4 only (inet:ipv4-address)")
            pf = v.get("port-forward")
            if pf is None:
                continue
            if not isinstance(pf, dict):
                self.err(f"{vp}.port-forward: expected a container")
                continue
            for k in ("protocol", "external-port", "mapped-port"):
                if k not in pf:
                    self.err(f"{vp}.port-forward: missing required key {k!r}")
            if "protocol" in pf:
                self.chk_enum(pf["protocol"], {"tcp", "udp"}, f"{vp}.port-forward.protocol")
            n = {k: span(pf[k]) for k in ("external-port", "mapped-port") if k in pf}
            for k, s in n.items():
                if s is None:
                    self.err(f"{vp}.port-forward.{k}: {pf[k]!r} is not a port (1..65535) or a range (low-high)")
            if len(n) == 2 and None not in n.values() and n["external-port"] != n["mapped-port"]:
                self.err(f"{vp}.port-forward: external-port and mapped-port have different numbers of ports")
        for x in _list(sec.get("ip-pool")):
            xp = f"{p}.ip-pool[{x.get('name')}]"
            for k in ("start-ip", "end-ip"):
                if k not in x:
                    self.err(f"{xp}: missing required key {k!r}")
                else:
                    self.chk_ip_address(x[k], f"{xp}.{k}")
            if "type" in x:
                self.chk_enum(x["type"], self.SEC_POOL_TYPE, f"{xp}.type")
            try:
                if ipaddress.ip_address(str(x["start-ip"])) > ipaddress.ip_address(str(x["end-ip"])):
                    self.err(f"{xp}: start-ip is after end-ip")
            except (KeyError, ValueError):
                pass

    QOS_PROTOCOL = {"ip", "tcp", "udp", "icmp"}
    QOS_PRIORITY = {"strict", "normal"}

    def _validate_srv6(self, sr: dict, p: str) -> None:
        """iida-network-srv6: locator (name・prefix・format)、encapsulation-source-address、
        isis-locator / bgp-locator (leafref → locator/name)。機種の上限 (形式・個数) は検証しない。"""
        names: set[str] = set()
        locs = _list(sr.get("locator"))
        if not locs:
            self.err(f"{p}: at least one locator is required (min-elements 1)")
        for j, lc in enumerate(locs):
            name = lc.get("name")
            lp = f"{p}.locator[{name if name is not None else j}]"
            if not isinstance(name, str) or not 1 <= len(name) <= 64 or not RE_DEVICE_ID.match(name):
                self.err(f"{lp}: 'name' must be 1..64 characters of [a-zA-Z0-9_-]")
            elif name in names:
                self.err(f"{lp}: duplicate name {name!r}")
            names.add(str(name))
            if "prefix" not in lc:
                self.err(f"{lp}: missing mandatory leaf 'prefix'")
            else:
                try:
                    net = ipaddress.ip_network(str(lc["prefix"]), strict=False)
                    if net.version != 6:
                        self.err(f"{lp}.prefix: {lc['prefix']!r} is not an IPv6 prefix")
                except ValueError:
                    self.err(f"{lp}.prefix: invalid ipv6-prefix {lc['prefix']!r}")
            if "format" in lc:
                self.chk_enum(lc["format"], SRV6_FORMAT, f"{lp}.format")
        if "encapsulation-source-address" in sr:
            a = str(sr["encapsulation-source-address"])
            try:
                if ipaddress.ip_address(a).version != 6:
                    self.err(f"{p}.encapsulation-source-address: {a!r} is not an IPv6 address")
            except ValueError:
                self.err(f"{p}.encapsulation-source-address: invalid ipv6-address {a!r}")
        for k in ("isis-locator", "bgp-locator"):
            if k in sr and sr[k] not in names:
                self.err(f"{p}.{k}: leafref to unknown locator {sr[k]!r}")

    def _validate_qos(self, qos: dict) -> None:
        """iida-network-qos: qos/policy-set と class-map (match・action)。"""
        seen: set[str] = set()
        for i, ps in enumerate(_list(qos.get("policy-set"))):
            name = ps.get("name")
            p = f"qos.policy-set[{name if name is not None else i}]"
            if not isinstance(name, str) or not 1 <= len(name) <= 64:
                self.err(f"{p}: 'name' must be a string of 1..64 characters")
            elif name in seen:
                self.err(f"{p}: duplicate name {name!r}")
            seen.add(str(name))
            cseen: set[str] = set()
            for j, cm in enumerate(_list(ps.get("class-map"))):
                cname = cm.get("name")
                cp = f"{p}.class-map[{cname if cname is not None else j}]"
                if not isinstance(cname, str) or not 1 <= len(cname) <= 64:
                    self.err(f"{cp}: 'name' must be a string of 1..64 characters")
                elif cname in cseen:
                    self.err(f"{cp}: duplicate name {cname!r}")
                cseen.add(str(cname))
                m = _dict(cm.get("match"))
                if "dscp" in m:
                    self.chk_uint(m["dscp"], 0, 63, f"{cp}.match.dscp")
                if "protocol" in m:
                    self.chk_enum(m["protocol"], self.QOS_PROTOCOL, f"{cp}.match.protocol")
                if "acl-name" in m and m["acl-name"] not in self.acl_names:
                    self.err(f"{cp}.match.acl-name: leafref to unknown acl-set {m['acl-name']!r}")
                a = _dict(cm.get("action"))
                for k in ("bandwidth-kbps", "max-bandwidth-kbps", "burst-size-bytes"):
                    if k in a:
                        self.chk_uint(a[k], 0, 4294967295, f"{cp}.action.{k}")
                if "set-dscp" in a:
                    self.chk_uint(a["set-dscp"], 0, 63, f"{cp}.action.set-dscp")
                if "shape-kbps" in a:
                    self.chk_uint(a["shape-kbps"], 8, 4294967295, f"{cp}.action.shape-kbps")
                if "child-policy" in a:
                    child = next((x for x in _list(qos.get("policy-set")) if x.get("name") == a["child-policy"]), None)
                    if child is None or a["child-policy"] == name:
                        self.err(f"{cp}.action.child-policy: leafref to unknown policy-set {a['child-policy']!r}")
                    elif any("child-policy" in _dict(x.get("action")) for x in _list(child.get("class-map"))):
                        self.err(f"{cp}.action.child-policy: policy-set {a['child-policy']!r} has a child-policy "
                                 "of its own (one level of nesting only)")
                    if "shape-kbps" not in a:
                        self.err(f"{cp}.action.child-policy: must be written together with shape-kbps")
                if "queue-priority" in a:
                    self.chk_enum(a["queue-priority"], self.QOS_PRIORITY, f"{cp}.action.queue-priority")

    def _validate_syslog(self, sl: dict, p: str) -> None:
        if "severity" in sl and sl["severity"] not in self.SYSLOG_SEVERITY:
            self.err(f"{p}.severity: {sl['severity']!r} is not one of {sorted(self.SYSLOG_SEVERITY)}")
        seen: set[str] = set()
        for j, srv in enumerate(_list(sl.get("server"))):
            sp = f"{p}.server[{j}]"
            addr = srv.get("address")
            if addr is None:
                self.err(f"{sp}: missing required key 'address'")
                continue
            self.chk_ip_address(addr, f"{sp}.address")
            if str(addr) in seen:
                self.err(f"{sp}: duplicate address {addr}")
            seen.add(str(addr))

    def _validate_dns(self, dns: dict, p: str) -> None:
        seen: set[str] = set()
        for j, srv in enumerate(_list(dns.get("server"))):
            srv = _dict(srv)
            addr = srv.get("address")
            if not addr:
                self.err(f"{p}.server[{j}]: missing required key 'address'")
                continue
            self.chk_ip_address(addr, f"{p}.server[{addr}].address")
            if str(addr) in seen:
                self.err(f"{p}.server[{addr}]: duplicate address {addr}")
            seen.add(str(addr))
        for j, v in enumerate(_list(dns.get("vrf"))):
            v = _dict(v)
            if not v.get("name"):
                self.err(f"{p}.vrf[{j}]: missing required key 'name'")
                continue
            for k, srv in enumerate(_list(v.get("server"))):
                if not _dict(srv).get("address"):
                    self.err(f"{p}.vrf[{v['name']}].server[{k}]: missing required key 'address'")
                else:
                    self.chk_ip_address(srv["address"], f"{p}.vrf[{v['name']}].server[{srv['address']}].address")

    def _validate_baseline(self, b: dict, p: str) -> None:
        for k in ("http-server", "lldp", "cdp", "source-route", "proxy-arp", "icmp-redirects", "tcp-keepalives", "log-timestamps"):
            if k in b and not isinstance(b[k], bool):
                self.err(f"{p}.{k}: must be true or false")
        if "timezone" in b:
            tz = _dict(b["timezone"])
            if not tz.get("name"):
                self.err(f"{p}.timezone: missing mandatory leaf 'name'")
            if "offset-hours" in tz and not (isinstance(tz["offset-hours"], int) and -23 <= tz["offset-hours"] <= 23):
                self.err(f"{p}.timezone.offset-hours: must be -23..23")
            if "offset-minutes" in tz:
                self.chk_uint(tz["offset-minutes"], 0, 59, f"{p}.timezone.offset-minutes")
        if "log-buffer-size" in b:
            self.chk_uint(b["log-buffer-size"], 0, 4294967295, f"{p}.log-buffer-size")
        if "persistent-log" in b:
            pl = _dict(b["persistent-log"])
            for k, low in (("size", 16384), ("file-size", 8192)):
                if k not in pl:
                    self.err(f"{p}.persistent-log: missing mandatory leaf {k!r}")
                else:
                    self.chk_uint(pl[k], low, 2147483647, f"{p}.persistent-log.{k}")
        if "load-interval" in b:
            self.chk_uint(b["load-interval"], 30, 600, f"{p}.load-interval")
            if isinstance(b["load-interval"], int) and b["load-interval"] % 30:
                self.err(f"{p}.load-interval: must be a multiple of 30")

    def _validate_access(self, acc: dict, p: str) -> None:
        seen: set[str] = set()
        for j, u in enumerate(_list(acc.get("user"))):
            u = _dict(u)
            name = u.get("name")
            if not name:
                self.err(f"{p}.user[{j}]: missing required key 'name'")
                continue
            if str(name) in seen:
                self.err(f"{p}.user[{name}]: duplicate name {name!r}")
            seen.add(str(name))
            if "privilege" in u:
                self.chk_uint(u["privilege"], 0, 15, f"{p}.user[{name}].privilege")
            if "secret-ref" in u:
                self.chk_pattern(str(u["secret-ref"]), RE_SECRET_REF, f"{p}.user[{name}].secret-ref")
            for k in ("secret", "password"):
                if k in u:
                    self.err(f"{p}.user[{name}].{k}: passwords are not written in the model (use 'secret-ref')")
        groups: set[str] = set()
        servers: set[str] = set()
        for j, g in enumerate(_list(acc.get("server-group"))):
            g = _dict(g)
            gname = g.get("name")
            if not gname:
                self.err(f"{p}.server-group[{j}]: missing required key 'name'")
                continue
            gp = f"{p}.server-group[{gname}]"
            self.chk_keys(g, {"name", "type", "source-interface", "via-out-of-band", "server"}, gp)
            self.chk_pattern(str(gname), RE_AAA_NAME, f"{gp}.name")
            if str(gname) == "local":
                self.err(f"{gp}.name: 'local' is the name of the local method")
            if str(gname) in groups:
                self.err(f"{gp}: duplicate name {gname!r}")
            groups.add(str(gname))
            if "type" not in g:
                self.err(f"{gp}: missing mandatory leaf 'type'")
            else:
                self.chk_enum(g["type"], {"radius", "tacacs"}, f"{gp}.type")
            if not _list(g.get("server")):
                self.err(f"{gp}.server: at least one server is required")
            for k, sv in enumerate(_list(g.get("server"))):
                sv = _dict(sv)
                sname = sv.get("name")
                if not sname:
                    self.err(f"{gp}.server[{k}]: missing required key 'name'")
                    continue
                sp = f"{gp}.server[{sname}]"
                self.chk_keys(sv, {"name", "address", "secret-ref", "auth-port", "acct-port"}, sp)
                self.chk_pattern(str(sname), RE_AAA_NAME, f"{sp}.name")
                if str(sname) in servers:
                    self.err(f"{sp}: duplicate server name {sname!r} (a server name is unique across the groups)")
                servers.add(str(sname))
                if "address" not in sv:
                    self.err(f"{sp}: missing mandatory leaf 'address'")
                else:
                    self.chk_pattern(str(sv["address"]), RE_AAA_IPV4, f"{sp}.address")
                if "secret-ref" not in sv:
                    self.err(f"{sp}: missing mandatory leaf 'secret-ref'")
                else:
                    self.chk_pattern(str(sv["secret-ref"]), RE_SECRET_REF, f"{sp}.secret-ref")
                for k2 in ("key", "secret", "password"):
                    if k2 in sv:
                        self.err(f"{sp}.{k2}: shared keys are not written in the model (use 'secret-ref')")
                for k2 in ("auth-port", "acct-port"):
                    if k2 in sv:
                        self.chk_uint(sv[k2], 1, 65535, f"{sp}.{k2}")
                        if g.get("type") == "tacacs":
                            self.err(f"{sp}.{k2}: only for a RADIUS server")
        for key in ("login-authentication", "exec-authorization"):
            for x in _list(acc.get(key)):
                if str(x) != "local" and "server-group" in acc and str(x) not in groups:
                    self.err(f"{p}.{key}: method {x!r} is neither 'local' nor a server-group of this access")
        rl = acc.get("remote-login")
        if rl is not None:
            rl = _dict(rl)
            for x in _list(rl.get("protocol")):
                self.chk_enum(x, {"ssh", "telnet"}, f"{p}.remote-login.protocol")
            if "idle-timeout-minutes" in rl:
                self.chk_uint(rl["idle-timeout-minutes"], 0, 35791, f"{p}.remote-login.idle-timeout-minutes")
            self.chk_keys(rl, {"protocol", "idle-timeout-minutes", "source-acl", "ssh-server"},
                          f"{p}.remote-login")
            ss = rl.get("ssh-server")
            if ss is not None:
                ss = _dict(ss)
                self.chk_keys(ss, {"domain-name", "rsa-modulus"}, f"{p}.remote-login.ssh-server")
                dn = ss.get("domain-name")
                if not (isinstance(dn, str) and 1 <= len(dn) <= 253):
                    self.err(f"{p}.remote-login.ssh-server.domain-name: expected a string of 1..253 characters")
                if "rsa-modulus" in ss and ss["rsa-modulus"] not in (2048, 3072, 4096):
                    self.err(f"{p}.remote-login.ssh-server.rsa-modulus: expected 2048, 3072 or 4096")

    def _validate_snmp(self, s: dict, p: str) -> None:
        for k in ("location", "contact"):
            if k in s and not (isinstance(s[k], str) and 1 <= len(s[k]) <= 255):
                self.err(f"{p}.{k}: expected a string of 1..255 characters")
        names: set[str] = set()
        refs: dict[str, str] = {}
        for j, c in enumerate(_list(s.get("community"))):
            c = _dict(c)
            name = c.get("name")
            if not name:
                self.err(f"{p}.community[{j}]: missing required key 'name'")
                continue
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", str(name)):
                self.err(f"{p}.community[{j}].name: {name!r} must be 1..32 of A-Z a-z 0-9 _ . -")
            if str(name) in names:
                self.err(f"{p}.community[{name}]: duplicate name")
            names.add(str(name))
            if "access" in c:
                self.chk_enum(c["access"], {"read-only", "read-write"}, f"{p}.community[{name}].access")
            if "secret-ref" in c:
                ref = str(c["secret-ref"])
                self.chk_pattern(ref, RE_SECRET_REF, f"{p}.community[{name}].secret-ref")
                if ref in refs:
                    self.err(f"{p}.community[{name}].secret-ref: {ref!r} is already used by community {refs[ref]!r} "
                             "(two entries would become the same community)")
                refs.setdefault(ref, str(name))
        seen: set[str] = set()
        for j, t in enumerate(_list(s.get("trap-receiver"))):
            t = _dict(t)
            addr = t.get("address")
            if not addr:
                self.err(f"{p}.trap-receiver[{j}]: missing required key 'address'")
                continue
            tp = f"{p}.trap-receiver[{addr}]"
            self.chk_ip_address(addr, f"{tp}.address")
            if str(addr) in seen:
                self.err(f"{tp}: duplicate address")
            seen.add(str(addr))
            if not t.get("community"):
                self.err(f"{tp}: missing mandatory leaf 'community'")
            elif str(t["community"]) not in names:
                self.err(f"{tp}.community: leafref to unknown community {t['community']!r} (not in {p}.community)")

    def _validate_services(self, svc: dict) -> None:
        self._validate_snmp(_dict(svc.get("snmp")), "services.snmp")
        self._validate_ntp(_dict(svc.get("ntp")), "services.ntp")
        self._validate_dns(_dict(svc.get("dns")), "services.dns")
        self._validate_syslog(_dict(svc.get("syslog")), "services.syslog")
        seen: set[str] = set()
        for i, ds in enumerate(_list(svc.get("device-services"))):
            p = f"services.device-services[{i}]"
            did = ds.get("device-id")
            if not did:
                self.err(f"{p}: missing required key 'device-id'")
                continue
            if did in seen:
                self.err(f"{p}: duplicate device-id {did!r}")
            seen.add(did)
            p = f"services.device-services[{did}]"
            self.chk_device_ref(did, f"{p}.device-id")
            if "ntp" in ds:
                self._validate_ntp(_dict(ds.get("ntp")), f"{p}.ntp")
            if "syslog" in ds:
                self._validate_syslog(_dict(ds.get("syslog")), f"{p}.syslog")
            if "dns" in ds:
                self._validate_dns(_dict(ds.get("dns")), f"{p}.dns")
            if "snmp" in ds:
                self._validate_snmp(_dict(ds.get("snmp")), f"{p}.snmp")

    # ── sites (iida-network-model-sites) ────────────────────────────────────

    def _check_location(self, loc: dict, p: str) -> None:
        """Device location: site-id refers to sites/site when that list exists; floor / floor-level."""
        if "site-id" in loc and self.site_ids is not None and str(loc["site-id"]) not in self.site_ids:
            self.err(f"{p}.site-id: leafref to unknown site {loc['site-id']!r} (not in sites/site)")
        if "floor" in loc and (not isinstance(loc["floor"], str) or not (1 <= len(loc["floor"]) <= 32)):
            self.err(f"{p}.floor: expected a string of 1..32 characters, got {loc['floor']!r}")
        if "floor-level" in loc:
            lv = loc["floor-level"]
            if not isinstance(lv, int) or isinstance(lv, bool) or not (-20 <= lv <= 300):
                self.err(f"{p}.floor-level: expected an integer in [-20..300], got {lv!r}")
            elif "floor" not in loc:
                self.err(f"{p}.floor-level: floor-level is given without floor")
            else:
                key = (str(loc.get("site-id", "")), str(loc.get("building", "")), str(loc["floor"]))
                prev = self.floor_levels.setdefault(key, (lv, p))
                if prev[0] != lv:
                    self.err(f"{p}.floor-level: {lv} differs from {prev[0]} given for the same floor "
                             f"{key[2]!r} (site {key[0]!r}, building {key[1]!r}) at {prev[1]}")

    def _validate_sites(self, st: dict) -> None:
        def ids(lst: str, key: str, pat: re.Pattern | None) -> set[str]:
            seen: set[str] = set()
            for i, x in enumerate(_list(st.get(lst))):
                p = f"sites.{lst}[{i}]"
                if not isinstance(x, dict):
                    self.err(f"{p}: expected a mapping")
                    continue
                v = x.get(key)
                if v in (None, ""):
                    self.err(f"{p}: missing required key {key!r}")
                    continue
                v = str(v)
                if pat:
                    self.chk_pattern(v, pat, f"{p}.{key}")
                if v in seen:
                    self.err(f"{p}: duplicate {key} {v!r}")
                seen.add(v)
            return seen

        regions = ids("region", "region-id", RE_NAME)
        types = ids("site-type", "type-id", RE_NAME)
        ids("site", "site-id", None)
        ids("circuit", "circuit-id", RE_NAME)
        ids("overlay", "overlay-id", RE_NAME)

        parent = {}
        for r in _list(st.get("region")):
            r = _dict(r)
            rid = str(r.get("region-id"))
            if "parent" in r:
                if str(r["parent"]) not in regions:
                    self.err(f"sites.region[{rid}].parent: leafref to unknown region {r['parent']!r}")
                else:
                    parent[rid] = str(r["parent"])
        for rid in parent:  # a region must not be its own ancestor
            seen, cur = {rid}, parent.get(rid)
            while cur:
                if cur in seen:
                    self.err(f"sites.region[{rid}].parent: regions form a loop through {cur!r}")
                    break
                seen.add(cur)
                cur = parent.get(cur)

        def params(obj: dict, p: str) -> None:
            seen_p: set[str] = set()
            for j, x in enumerate(_list(obj.get("parameter"))):
                x = _dict(x)
                n = x.get("name")
                if n in (None, ""):
                    self.err(f"{p}.parameter[{j}]: missing required key 'name'")
                    continue
                self.chk_pattern(str(n), RE_PARAM, f"{p}.parameter[{j}].name")
                if str(n) in seen_p:
                    self.err(f"{p}.parameter[{j}]: duplicate name {n!r}")
                seen_p.add(str(n))

        for t in _list(st.get("site-type")):
            t = _dict(t)
            params(t, f"sites.site-type[{t.get('type-id')}]")

        for s in _list(st.get("site")):
            s = _dict(s)
            p = f"sites.site[{s.get('site-id')}]"
            params(s, p)
            if "site-type" in s and str(s["site-type"]) not in types:
                self.err(f"{p}.site-type: leafref to unknown site-type {s['site-type']!r}")
            if "region" in s and str(s["region"]) not in regions:
                self.err(f"{p}.region: leafref to unknown region {s['region']!r}")

        for c in _list(st.get("circuit")):
            c = _dict(c)
            p = f"sites.circuit[{c.get('circuit-id')}]"
            if "service-type" in c:
                self.chk_enum(c["service-type"], CIRCUIT_SVC, f"{p}.service-type")
            if "role" in c:
                self.chk_enum(c["role"], CIRCUIT_ROLE, f"{p}.role")
            if "bandwidth-mbps" in c:
                self.chk_uint(c["bandwidth-mbps"], 1, 4_294_967_295, f"{p}.bandwidth-mbps")
            if "mtu-bytes" in c:
                self.chk_uint(c["mtu-bytes"], 576, 9216, f"{p}.mtu-bytes")
            if "as-override" in c:
                self.chk_bool(c["as-override"], f"{p}.as-override")
            if "network" in c:
                self.chk_pattern(str(c["network"]), RE_NAME, f"{p}.network")
            eps = _list(c.get("endpoint"))
            if not 1 <= len(eps) <= 2:
                self.err(f"{p}.endpoint: expected 1 or 2 endpoints, got {len(eps)}")
            if len(eps) == 1 and not c.get("network"):
                self.err(f"{p}.network: mandatory when the circuit has one endpoint (the carrier network it connects to)")
            eseen: set[str] = set()
            for j, e in enumerate(eps):
                e = _dict(e)
                ep = f"{p}.endpoint[{j}]"
                sid = e.get("site-id")
                if sid in (None, ""):
                    self.err(f"{ep}: missing required key 'site-id'")
                    continue
                sid = str(sid)
                if sid in eseen:
                    self.err(f"{ep}: duplicate site-id {sid!r}")
                eseen.add(sid)
                if sid not in (self.site_ids or set()):
                    self.err(f"{ep}.site-id: leafref to unknown site {sid!r}")
                if "interface-id" in e and "device-id" not in e:
                    self.err(f"{ep}.interface-id: interface-id is given without device-id")
                if "device-id" in e and self.chk_device_ref(e["device-id"], f"{ep}.device-id"):
                    if "interface-id" in e:
                        self.chk_iface_ref(e["device-id"], e["interface-id"], f"{ep}.interface-id")
                    dsite = _dict(self.device_loc.get(e["device-id"])).get("site-id")
                    if dsite is not None and str(dsite) != sid:
                        self.err(f"{ep}.device-id: device {e['device-id']!r} is at site {dsite!r}, not {sid!r}")

        nets = {str(_dict(c).get("network")) for c in _list(st.get("circuit")) if _dict(c).get("network")}
        for o in _list(st.get("overlay")):
            o = _dict(o)
            p = f"sites.overlay[{o.get('overlay-id')}]"
            if "type" in o:
                self.chk_enum(o["type"], OVERLAY_TYPE, f"{p}.type")
            topo = str(o.get("topology") or "hub-and-spoke")
            self.chk_enum(topo, OVERLAY_TOPO, f"{p}.topology")
            for j, u in enumerate(_list(o.get("underlay"))):
                self.chk_pattern(str(u), RE_NAME, f"{p}.underlay[{j}]")
                if nets and str(u) not in nets:
                    self.warn(f"{p}.underlay[{j}]: no circuit connects to network {u!r}")
            if "sd-wan" in o:
                sd = _dict(o["sd-wan"])
                if o.get("type") != "sd-wan":
                    self.err(f"{p}.sd-wan: only when type = 'sd-wan'")
                port = _dict(sd.get("validator")).get("port")
                if port is not None and not (isinstance(port, int) and 1 <= port <= 65535):
                    self.err(f"{p}.sd-wan.validator.port: must be 1..65535")
                for k, x in _dict(sd.get("nat-timeout")).items():
                    if k not in ("tcp", "udp"):
                        self.err(f"{p}.sd-wan.nat-timeout.{k}: unknown leaf (tcp / udp)")
                    else:
                        self.chk_uint(x, 1, 4294967295, f"{p}.sd-wan.nat-timeout.{k}")
                tseen: set[str] = set()
                for j, t in enumerate(_list(sd.get("transport"))):
                    t = _dict(t)
                    tp = f"{p}.sd-wan.transport[{t.get('network', j)}]"
                    net = t.get("network")
                    if not net:
                        self.err(f"{tp}: missing required key 'network'")
                        continue
                    if str(net) in tseen:
                        self.err(f"{tp}: duplicate network {net!r}")
                    tseen.add(str(net))
                    self.chk_pattern(str(net), RE_NAME, f"{tp}.network")
                    if nets and str(net) not in nets:
                        self.warn(f"{tp}: no circuit connects to network {net!r}")
                    if "color" not in t:
                        self.err(f"{tp}: missing mandatory leaf 'color'")
                    else:
                        self.chk_pattern(str(t["color"]), RE_SDWAN_WORD, f"{tp}.color")
                    for sv in _list(t.get("allow-service")):
                        self.chk_pattern(str(sv), RE_SDWAN_WORD, f"{tp}.allow-service")
            self._validate_ipsec(o, p)
            ms = _list(o.get("member"))
            if not ms:
                self.err(f"{p}.member: at least one member is required")
            mseen: set[str] = set()
            roles: list[str] = []
            for j, m in enumerate(ms):
                m = _dict(m)
                mp = f"{p}.member[{j}]"
                sid = m.get("site-id")
                if sid in (None, ""):
                    self.err(f"{mp}: missing required key 'site-id'")
                    continue
                sid = str(sid)
                if sid in mseen:
                    self.err(f"{mp}: duplicate site-id {sid!r}")
                mseen.add(sid)
                if sid not in (self.site_ids or set()):
                    self.err(f"{mp}.site-id: leafref to unknown site {sid!r}")
                role = str(m.get("role") or "spoke")
                self.chk_enum(role, OVERLAY_ROLE, f"{mp}.role")
                roles.append(role)
                if "sd-wan-site-id" in m and not (isinstance(m["sd-wan-site-id"], int) and m["sd-wan-site-id"] >= 1):
                    self.err(f"{mp}.sd-wan-site-id: must be an integer >= 1")
                eseen: set[str] = set()
                for k, e in enumerate(_list(m.get("edge"))):
                    e = _dict(e)
                    ep = f"{mp}.edge[{e.get('device-id', k)}]"
                    did = e.get("device-id")
                    if not did:
                        self.err(f"{ep}: missing required key 'device-id'")
                        continue
                    if did in eseen:
                        self.err(f"{ep}: duplicate device-id {did!r}")
                    eseen.add(did)
                    self.chk_device_ref(did, f"{ep}.device-id")
                    if "system-ip" in e:
                        self.chk_pattern(str(e["system-ip"]), RE_SYSTEM_IP, f"{ep}.system-ip")
                    for a_ in _list(e.get("advertise")):
                        self.chk_enum(a_, SDWAN_ADVERTISE, f"{ep}.advertise")
            if topo == "hub-and-spoke" and ms and "hub" not in roles:
                self.warn(f"{p}: hub-and-spoke overlay without a hub member")
            if topo == "point-to-point" and len(ms) != 2:
                self.err(f"{p}.member: a point-to-point overlay has exactly 2 members, got {len(ms)}")

    def _validate_ipsec(self, o: dict, p: str) -> None:
        """sites/overlay の ipsec と tunnel。"""
        for k in ("ipsec", "tunnel"):
            if k in o and o.get("type") != "ipsec":
                self.err(f"{p}.{k}: only when type = 'ipsec'")
        if "ipsec" in o:
            x, q = _dict(o["ipsec"]), f"{p}.ipsec"
            self.chk_keys(x, {"ike-version", "authentication", "secret-ref", "ike", "esp", "dpd", "tunnel-mtu-bytes",
                              "tunnel-tcp-mss", "address-pool"}, q)
            if "ike-version" in x and x["ike-version"] != 2:
                self.err(f"{q}.ike-version: only 2")
            if "authentication" in x:
                self.chk_enum(x["authentication"], {"pre-shared-key"}, f"{q}.authentication")
            if "secret-ref" in x:
                self.chk_pattern(x["secret-ref"], RE_SECRET_REF, f"{q}.secret-ref")
            for name, ranges in (("ike", (120, 86400)), ("esp", (120, 172800))):
                s_ = _dict(x.get(name))
                self.chk_keys(s_, {"encryption", "integrity", "lifetime-seconds"} | ({"dh-group"} if name == "ike" else {"pfs-group"}),
                              f"{q}.{name}")
                for k, allowed in (("encryption", IPSEC_ENC), ("integrity", IPSEC_INTEG), ("dh-group", None)):
                    if k not in s_:
                        continue
                    if not isinstance(s_[k], list):
                        self.err(f"{q}.{name}.{k}: expected a list")
                        continue
                    if len(set(map(str, s_[k]))) != len(s_[k]):
                        self.err(f"{q}.{name}.{k}: duplicate value")
                    for j, v in enumerate(s_[k]):
                        if allowed:
                            self.chk_enum(v, allowed, f"{q}.{name}.{k}[{j}]")
                        else:
                            self.chk_uint(v, 1, 32, f"{q}.{name}.{k}[{j}]")
                if "pfs-group" in s_:
                    self.chk_uint(s_["pfs-group"], 1, 32, f"{q}.{name}.pfs-group")
                if "lifetime-seconds" in s_:
                    self.chk_uint(s_["lifetime-seconds"], *ranges, f"{q}.{name}.lifetime-seconds")
            if "dpd" in x:
                d_ = _dict(x["dpd"])
                self.chk_keys(d_, {"interval-seconds", "retry-seconds"}, f"{q}.dpd")
                for k, lo, hi in (("interval-seconds", 10, 3600), ("retry-seconds", 2, 60)):
                    if k not in d_:
                        self.err(f"{q}.dpd: missing mandatory leaf {k!r}")
                    else:
                        self.chk_uint(d_[k], lo, hi, f"{q}.dpd.{k}")
            if "tunnel-mtu-bytes" in x:
                self.chk_uint(x["tunnel-mtu-bytes"], 576, 9216, f"{q}.tunnel-mtu-bytes")
            if "tunnel-tcp-mss" in x:
                self.chk_uint(x["tunnel-tcp-mss"], 500, 1460, f"{q}.tunnel-tcp-mss")
            if "address-pool" in x:
                try:
                    if ipaddress.IPv4Network(str(x["address-pool"])).prefixlen > 30:
                        self.err(f"{q}.address-pool: at most /30")
                except ValueError:
                    self.err(f"{q}.address-pool: invalid IPv4 prefix {x['address-pool']!r}")
        edges = {str(_dict(e).get("device-id")) for m in _list(o.get("member")) for e in _list(_dict(m).get("edge"))}
        seen: set[str] = set()
        for j, t in enumerate(_list(o.get("tunnel"))):
            t = _dict(t)
            tid = t.get("tunnel-id")
            q = f"{p}.tunnel[{tid or j}]"
            if not tid:
                self.err(f"{q}: missing required key 'tunnel-id'")
            else:
                self.chk_pattern(tid, RE_NAME, f"{q}.tunnel-id")
                if tid in seen:
                    self.err(f"{q}: duplicate tunnel-id {tid!r}")
                seen.add(tid)
            self.chk_keys(t, {"tunnel-id", "secret-ref", "a", "b"}, q)
            if "secret-ref" in t:
                self.chk_pattern(t["secret-ref"], RE_SECRET_REF, f"{q}.secret-ref")
            nets = []
            for k in ("a", "b"):
                e = _dict(t.get(k))
                self.chk_keys(e, {"device-id", "address", "interface-id", "source-interface-id", "identity", "object-names"}, f"{q}.{k}")
                if "identity" in e:
                    self.chk_pattern(e["identity"], RE_IPSEC_ID, f"{q}.{k}.identity")
                if "object-names" in e:
                    names = _dict(e["object-names"])
                    self.chk_keys(names, IPSEC_NAMES, f"{q}.{k}.object-names")
                    for n in sorted(set(names) & IPSEC_NAMES):
                        self.chk_pattern(names[n], RE_OBJ_NAME, f"{q}.{k}.object-names.{n}")
                did = e.get("device-id")
                if not did:
                    self.err(f"{q}.{k}: missing mandatory leaf 'device-id'")
                    continue
                if self.chk_device_ref(did, f"{q}.{k}.device-id") and did not in edges:
                    self.err(f"{q}.{k}.device-id: {did!r} is not an edge of a member of the overlay")
                if "interface-id" in e:
                    self.chk_pattern(e["interface-id"], RE_IF_ID, f"{q}.{k}.interface-id")
                if "source-interface-id" in e:
                    self.chk_iface_ref(did, e["source-interface-id"], f"{q}.{k}.source-interface-id")
                if "address" in e:
                    try:
                        if "/" not in str(e["address"]):
                            raise ValueError
                        nets.append(ipaddress.IPv4Interface(str(e["address"])))
                    except ValueError:
                        self.err(f"{q}.{k}.address: expected address/length, got {e['address']!r}")
            if len(nets) == 2 and (nets[0].network != nets[1].network or nets[0].ip == nets[1].ip):
                self.err(f"{q}: the addresses {nets[0]} and {nets[1]} are not two addresses of one subnet")

    # ── design notes (iida-network-model-notes) ─────────────────────────────

    def _check_design_note(self, note: Any, path: str) -> None:
        if not isinstance(note, dict):
            self.err(f"{path}: design-note must be a mapping, got {type(note).__name__}")
            return
        intent = note.get("intent")
        if not isinstance(intent, str) or not intent.strip():
            self.err(f"{path}.intent: missing (mandatory when design-note is present)")
        for k in note:
            if k not in DESIGN_NOTE_KEYS:
                self.err(f"{path}: unknown leaf {k!r}, expected one of {sorted(DESIGN_NOTE_KEYS)}")
        if "decided-by" in note and not isinstance(note["decided-by"], str):
            self.err(f"{path}.decided-by: expected string")
        if "decided-on" in note:
            self.chk_pattern(str(note["decided-on"]), RE_DATE, f"{path}.decided-on")
        if "change-id" in note:
            self.chk_pattern(note["change-id"], RE_CHG_ID, f"{path}.change-id")
        if "reference" in note:
            refs = note["reference"]
            if not isinstance(refs, list) or not all(isinstance(r, str) for r in refs):
                self.err(f"{path}.reference: expected a list of strings")

    def _walk_design_notes(self, node: Any, schema: str, path: str) -> None:
        """Find every design-note and check where it is and what it holds."""
        if isinstance(node, list):
            for i, x in enumerate(node):
                self._walk_design_notes(x, schema, f"{path}[{i}]")
            return
        if not isinstance(node, dict):
            return
        for k, v in node.items():
            sub = f"{schema}/{k}" if schema else k
            if k == "design-note":
                if schema not in DESIGN_NOTE_PARENTS:
                    self.err(f"{path}.design-note: design-note is not defined under {schema or 'network-model'!r}")
                self._check_design_note(v, f"{path}.design-note")
            else:
                self._walk_design_notes(v, sub, f"{path}.{k}")

    # ── design policies (iida-network-model-notes) ──────────────────────────

    def _validate_policies(self, items: Any, st: dict) -> None:
        if not isinstance(items, list):
            self.err("network-model.design-policy: must be a list")
            return
        known = {"type": {str(x.get("type-id")) for x in _list(st.get("site-type")) if isinstance(x, dict)},
                 "site": {str(x.get("site-id")) for x in _list(st.get("site")) if isinstance(x, dict)}}
        seen: set[tuple[str, str]] = set()
        for i, x in enumerate(items):
            p = f"network-model.design-policy[{i}]"
            if not isinstance(x, dict):
                self.err(f"{p}: must be a mapping, got {type(x).__name__}")
                continue
            for k in x:
                if k not in DESIGN_POLICY_KEYS:
                    self.err(f"{p}: unknown leaf {k!r}, expected one of {sorted(DESIGN_POLICY_KEYS)}")
            theme, scope = str(x.get("theme") or ""), str(x.get("scope") or "")
            if theme not in POLICY_EXPECT:
                self.err(f"{p}.theme: unknown theme {theme!r}, expected one of {sorted(POLICY_EXPECT)}")
            kind, _, ref = scope.partition(":")
            if scope != "all" and (kind not in known or not ref):
                self.err(f"{p}.scope: expected 'all', 'type:<type-id>' or 'site:<site-id>', got {scope!r}")
            elif scope != "all" and ref not in known[kind]:
                self.err(f"{p}.scope: {'site type' if kind == 'type' else 'site'} {ref!r} is not defined in sites")
            if (theme, scope) in seen:
                self.err(f"{p}: duplicate key ({theme}, {scope})")
            seen.add((theme, scope))
            if not isinstance(x.get("choice"), str) or not x["choice"].strip():
                self.err(f"{p}.choice: missing (mandatory)")
            for k in ("rationale", "residual-risk"):
                if k in x and (not isinstance(x[k], str) or not x[k].strip()):
                    self.err(f"{p}.{k}: expected a non-empty string")
            for k in ("alternative", "reference", "expect"):
                if k in x and (not isinstance(x[k], list) or not all(isinstance(r, str) and r.strip() for r in x[k])):
                    self.err(f"{p}.{k}: expected a list of strings")
            words = [str(w) for w in _list(x.get("expect"))]
            for w in words:
                if theme in POLICY_EXPECT and w not in POLICY_EXPECT[theme]:
                    self.err(f"{p}.expect: {w!r} is not a word of the theme {theme!r}, expected one of {sorted(POLICY_EXPECT[theme])}")
            if len(set(words)) != len(words):
                self.err(f"{p}.expect: the same word twice")
            for c in POLICY_CONFLICT:
                if c <= set(words):
                    self.err(f"{p}.expect: {' and '.join(sorted(c))} cannot hold at the same time")

    # ── maintenance plans (iida-network-maintenance) ────────────────────────

    def _validate_maintenance(self, mp: dict) -> None:
        seen: set[str] = set()
        for i, pl in enumerate(_list(mp.get("plan"))):
            p = f"maintenance-plans.plan[{i}]"
            if not isinstance(pl, dict):
                self.err(f"{p}: expected a mapping")
                continue
            pid = pl.get("plan-id")
            if not pid:
                self.err(f"{p}: missing required key 'plan-id'")
                continue
            self.chk_pattern(pid, RE_CHG_ID, f"{p}.plan-id")
            if pid in seen:
                self.err(f"{p}: duplicate plan-id {pid!r}")
            seen.add(pid)
            p = f"maintenance-plans.plan[{pid}]"
            for k in ("title", "scheduled-start", "scheduled-end"):
                if not pl.get(k):
                    self.err(f"{p}: missing mandatory leaf {k!r}")
            if "status" in pl:
                self.chk_enum(pl["status"], PLAN_STATUS, f"{p}.status")
            if "risk-level" in pl:
                self.chk_enum(pl["risk-level"], RISK_LEVEL, f"{p}.risk-level")
            for k in ("reason", "requested-by", "description", "created-by"):
                if k in pl and not isinstance(pl[k], str):
                    self.err(f"{p}.{k}: expected string")
            devs = _list(pl.get("affected-device"))
            if not devs:
                self.err(f"{p}.affected-device: at least one entry is required (min-elements 1)")
            dseen: set[str] = set()
            for j, d in enumerate(devs):
                dp = f"{p}.affected-device[{j}]"
                did = _dict(d).get("device-id")
                if not did:
                    self.err(f"{dp}: missing required key 'device-id'")
                    continue
                self.chk_pattern(did, RE_DEVICE_ID, f"{dp}.device-id")
                if did in dseen:
                    self.err(f"{dp}: duplicate device-id {did!r}")
                dseen.add(did)
                if "scope" in d:
                    self.chk_enum(d["scope"], MAINT_SCOPE, f"{dp}.scope")
            tseen: set[str] = set()
            for j, dc in enumerate(_list(pl.get("decision"))):
                dp = f"{p}.decision[{j}]"
                dc = _dict(dc)
                topic = dc.get("topic")
                if not isinstance(topic, str) or not topic:
                    self.err(f"{dp}: missing required key 'topic'")
                    continue
                if topic in tseen:
                    self.err(f"{dp}: duplicate topic {topic!r}")
                tseen.add(topic)
                if not isinstance(dc.get("choice"), str) or not dc.get("choice"):
                    self.err(f"{dp}.choice: missing (mandatory)")
                alt = dc.get("alternative")
                if alt is not None and (not isinstance(alt, list) or not all(isinstance(a, str) for a in alt)):
                    self.err(f"{dp}.alternative: expected a list of strings")
                if "decided-on" in dc:
                    self.chk_pattern(str(dc["decided-on"]), RE_DATE, f"{dp}.decided-on")

    # ── entry point ───────────────────────────────────────────────────────────

    def validate(self) -> bool:
        if isinstance(self.data, dict) and "maintenance-plans" in self.data and "network-model" not in self.data:
            self._validate_maintenance(_dict(self.data["maintenance-plans"]))
            return len(self.errors) == 0
        if not isinstance(self.data, dict) or "network-model" not in self.data:
            self.err("top-level key 'network-model' is missing")
            return False

        self._walk_design_notes(self.data["network-model"], "", "network-model")

        self._collect_keys()
        nm = _dict(self.data["network-model"])
        if "design-policy" in nm:
            self._validate_policies(nm["design-policy"], _dict(nm.get("sites")))

        if "physical-layer" in nm:
            self._validate_physical(_dict(nm["physical-layer"]))
        else:
            self.warn("'physical-layer' section is absent")

        self.qos_names = {str(x.get("name")) for x in _list(_dict(nm.get("qos")).get("policy-set"))}
        if "layer2-layer" in nm:
            self._validate_l2(_dict(nm["layer2-layer"]))

        self.acl_names = {str(a.get("name")) for a in _list(_dict(nm.get("acl")).get("acl-set"))}
        if "acl" in nm:
            self._validate_acl(_dict(nm["acl"]))
        if "nat" in nm:
            self._validate_nat_instances(_dict(nm["nat"]), nm)

        if "qos" in nm:
            self._validate_qos(_dict(nm["qos"]))

        l3d = _dict(nm.get("layer3-layer"))
        self.vrf_names = {str(v.get("name")) for v in _list(l3d.get("vrf"))}
        self.rc_by_dev = {rc.get("device-id"): rc for rc in _list(l3d.get("routing-config")) if isinstance(rc, dict)}
        if "layer3-layer" in nm:
            self._validate_l3(_dict(nm["layer3-layer"]))

        if "management" in nm:
            self._validate_mgmt(_dict(nm["management"]))

        if "services" in nm:
            self._validate_services(_dict(nm["services"]))

        self._validate_small_leaves(nm)

        if "sites" in nm:
            self._validate_sites(_dict(nm["sites"]))

        if "security" in nm:
            self._validate_security(_dict(nm["security"]))

        if "evpn-vxlan" in nm:
            self._validate_evpn(_dict(nm["evpn-vxlan"]))

        if "address-plan" in nm:
            self._validate_address_plan(_dict(nm["address-plan"]), _dict(nm.get("sites")))

        if "number-plan" in nm:
            self._validate_number_plan(_dict(nm["number-plan"]), _dict(nm.get("sites")))

        self._unknown_keys(nm)
        return len(self.errors) == 0

    def _unknown_keys(self, nm: dict) -> None:
        """YANG のモジュールに無いキーを WARN にする (書いたつもりで読まれない値を黙って通さない。configbrain の品質ゲート F07)。
        形を詳しく見ている場所で ERROR にしたキーは重ねて出さない。"""
        global _SCHEMA
        if _SCHEMA is None:
            try:
                _SCHEMA = yang_schema.load(Path(__file__).resolve().parents[1]).get("network-model") or {}
            except Exception as e:  # noqa: BLE001
                self.warn(f"YANG のモジュールを読めず、知らないキーを確かめていない ({type(e).__name__}: {e})")
                _SCHEMA = {}
                return
        if not _SCHEMA:
            return
        errs = "\n".join(self.errors)
        for path, k, allowed in yang_schema.unknown_keys(nm, _SCHEMA, "network-model"):
            if f"{k!r}" in errs and "unknown key" in errs:
                continue
            near = [a for a in allowed if a.split("-")[0] == k.split("-")[0] or k in a or a in k][:5]
            self.warn(f"{path}: unknown key {k!r} (not in the YANG model; it is ignored)"
                      + (f", did you mean one of {near}?" if near else f", expected one of {allowed}"))


# ── CLI ───────────────────────────────────────────────────────────────────────

def validate_file(path: Path) -> tuple[int, int]:
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    v = Validator(data, path.name)
    v.validate()
    for e in v.errors:
        print(f"  [ERROR]  {e}")
    for w in v.warnings:
        print(f"  [WARN]   {w}")
    return len(v.errors), len(v.warnings)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate YAML topology files against iida-network-model YANG schema.",
        epilog="Example: validate_yang.py examples/sample_topology_small.yaml",
    )
    parser.add_argument("files", nargs="*", metavar="FILE", type=Path,
                        help="YAML topology file(s) to validate")
    args = parser.parse_args()
    if not args.files:
        parser.print_help()
        sys.exit(0)

    total_errors = total_warnings = 0
    for f in args.files:
        if not f.exists():
            print(f"\n[SKIP] {f} not found")
            continue
        print(f"\n{'─'*64}")
        print(f"  {f}")
        print(f"{'─'*64}")
        errs, warns = validate_file(f)
        total_errors   += errs
        total_warnings += warns
        status = "OK" if errs == 0 else "FAIL"
        print(f"  → {status}  ({errs} errors, {warns} warnings)")

    print(f"\n{'═'*64}")
    print(f"  TOTAL: {total_errors} errors, {total_warnings} warnings")
    print(f"{'═'*64}")
    sys.exit(0 if total_errors == 0 else 1)


if __name__ == "__main__":
    main()
