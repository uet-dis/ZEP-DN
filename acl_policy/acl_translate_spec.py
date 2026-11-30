"""
Supported NETCONF -> gNMI translation subset (OpenConfig ACL), checked BEFORE translation.

The adapter translates exactly what is listed here; anything else is rejected with
rpc-error `operation-not-supported` instead of being silently ignored (fail closed).
Before this check the adapter applied only the first acl-set / first acl-entry, dropped
unknown match fields (which can broaden an ACCEPT rule) and acknowledged partial edits.

Supported (openconfig-acl, http://openconfig.net/yang/acl):
  acl/acl-sets/acl-set          at most one per request; name, type (ACL_IPV4 | ACL_IPV6), config{name,type,description}
    operation: merge/replace/create (create or update the table+rule), delete/remove (delete the table)
  acl-set/acl-entries/acl-entry exactly one when creating; sequence-id, config{sequence-id,description},
                                actions/config/forwarding-action (ACCEPT | DROP, required),
                                ipv4|ipv6/config{protocol,source-address,destination-address},
                                transport/config{source-port,destination-port}
                                protocol 1/6/17 (IP_ICMP/IP_TCP/IP_UDP); ports only with TCP or UDP
                                (check_values, after YANG validation)
  acl/interfaces/interface      id, config{id}, ingress-acl-sets OR egress-acl-sets with set-name == the acl-set name
  'replace' is applied like 'merge' for the given set (other existing sets are not removed).
An empty <config/> (or empty <acl/>, <acl-sets/>) is a valid no-op.
"""
from typing import Optional

from lxml import etree

NC_NS = "urn:ietf:params:xml:ns:netconf:base:1.0"
ACL_NS = "http://openconfig.net/yang/acl"
OP_ATTR = f"{{{NC_NS}}}operation"

_LEAF = None
_BIND = {"set-name": _LEAF, "type": _LEAF, "config": {"set-name": _LEAF, "type": _LEAF}}
_MATCH = {"config": {"protocol": _LEAF, "source-address": _LEAF, "destination-address": _LEAF}}
ENTRY = {
    "sequence-id": _LEAF,
    "config": {"sequence-id": _LEAF, "description": _LEAF},
    "actions": {"config": {"forwarding-action": _LEAF}},
    "ipv4": _MATCH,
    "ipv6": _MATCH,
    "transport": {"config": {"source-port": _LEAF, "destination-port": _LEAF}},
}
ACL_SET = {
    "name": _LEAF,
    "type": _LEAF,
    "config": {"name": _LEAF, "type": _LEAF, "description": _LEAF},
    "acl-entries": {"acl-entry": ENTRY},
}
INTERFACE = {
    "id": _LEAF,
    "config": {"id": _LEAF},
    "ingress-acl-sets": {"ingress-acl-set": _BIND},
    "egress-acl-sets": {"egress-acl-set": _BIND},
}
ACL = {"acl-sets": {"acl-set": ACL_SET}, "interfaces": {"interface": INTERFACE}}

ACL_TYPES = {"ACL_IPV4", "ACL_IPV6"}
ACTIONS = {"ACCEPT", "DROP"}
PROTOCOLS = {"1": "IP_ICMP", "6": "IP_TCP", "17": "IP_UDP",
             "IP_ICMP": "IP_ICMP", "IP_TCP": "IP_TCP", "IP_UDP": "IP_UDP"}
PORT_PROTOCOLS = {"IP_TCP", "IP_UDP"}
WRITE_OPS = {"merge", "replace", "create"}
DELETE_OPS = {"delete", "remove"}


def _local(el) -> str:
    return etree.QName(el).localname


def _ident(text: Optional[str]) -> str:
    """identityref value without module prefix: 'oc-acl:ACL_IPV4' -> 'ACL_IPV4'."""
    return (text or "").strip().split(":")[-1]


def _children(el):
    return [c for c in el if isinstance(c.tag, str)]


def _walk(el, schema, path):
    """Reject elements outside the schema, foreign namespaces and unsupported operations."""
    for c in _children(el):
        name, here = _local(c), f"{path}/{_local(c)}"
        if etree.QName(c).namespace != ACL_NS:
            return f"element {here} from namespace '{etree.QName(c).namespace}' is not supported"
        if not isinstance(schema, dict) or name not in schema:
            return f"element {here} is not supported by the translator"
        op = c.get(OP_ATTR)
        if op is not None:
            op = op.strip()
            if op in DELETE_OPS and name != "acl-set":
                return f"operation '{op}' on {here} is not supported (only on acl-set)"
            if op not in WRITE_OPS | DELETE_OPS:
                return f"operation '{op}' on {here} is not supported"
        if schema[name] is not _LEAF:
            reason = _walk(c, schema[name], here)
            if reason:
                return reason
        elif _children(c):
            return f"leaf {here} must not have child elements"
    return None


def check_edit_config(config_el) -> Optional[str]:
    """Return None if the <config> can be translated completely, else the reason it cannot."""
    tops = _children(config_el)
    if not tops:
        return None                                              # empty edit = valid no-op
    if len(tops) != 1 or _local(tops[0]) != "acl" or etree.QName(tops[0]).namespace != ACL_NS:
        return "only a single openconfig-acl <acl> subtree can be translated"
    acl = tops[0]
    top_op = (acl.get(OP_ATTR) or "").strip()
    if top_op and top_op not in WRITE_OPS:
        return f"operation '{top_op}' on /acl is not supported"
    reason = _walk(acl, ACL, "/acl")
    if reason:
        return reason

    sets = acl.findall(f"{{{ACL_NS}}}acl-sets/{{{ACL_NS}}}acl-set")
    if len(sets) > 1:
        return f"{len(sets)} acl-set elements in one request; only one is supported"
    bindings = acl.findall(f"{{{ACL_NS}}}interfaces/{{{ACL_NS}}}interface")
    if not sets:
        return "interface bindings without an acl-set are not supported" if bindings else None

    s = sets[0]
    name = (s.findtext(f"{{{ACL_NS}}}name") or s.findtext(f"{{{ACL_NS}}}config/{{{ACL_NS}}}name") or "").strip()
    acl_type = _ident(s.findtext(f"{{{ACL_NS}}}type") or s.findtext(f"{{{ACL_NS}}}config/{{{ACL_NS}}}type"))
    if not name or acl_type not in ACL_TYPES:
        return f"acl-set needs a name and a type in {sorted(ACL_TYPES)} (got '{acl_type or None}')"
    if (s.get(OP_ATTR) or "").strip() in DELETE_OPS:
        return None                                              # delete of the whole set

    entries = s.findall(f"{{{ACL_NS}}}acl-entries/{{{ACL_NS}}}acl-entry")
    if len(entries) != 1:
        return f"acl-set '{name}' has {len(entries)} acl-entry elements; exactly one is supported per request"
    e = entries[0]
    if not (e.findtext(f"{{{ACL_NS}}}sequence-id") or e.findtext(f"{{{ACL_NS}}}config/{{{ACL_NS}}}sequence-id")):
        return "acl-entry without sequence-id"
    action = e.findtext(f"{{{ACL_NS}}}actions/{{{ACL_NS}}}config/{{{ACL_NS}}}forwarding-action")
    if action is None:
        return "acl-entry without forwarding-action"
    if _ident(action) not in ACTIONS:
        return f"forwarding-action '{_ident(action)}' is not supported"
    if e.find(f"{{{ACL_NS}}}ipv4") is not None and e.find(f"{{{ACL_NS}}}ipv6") is not None:
        return "an acl-entry cannot match both ipv4 and ipv6"
    # YANG `when` conditions of openconfig-acl (checked here, see yang_validate.py)
    if e.find(f"{{{ACL_NS}}}ipv4") is not None and acl_type != "ACL_IPV4":
        return "ipv4 match fields require an acl-set of type ACL_IPV4"
    if e.find(f"{{{ACL_NS}}}ipv6") is not None and acl_type != "ACL_IPV6":
        return "ipv6 match fields require an acl-set of type ACL_IPV6"

    for itf in bindings:
        ing = itf.findall(f"{{{ACL_NS}}}ingress-acl-sets/{{{ACL_NS}}}ingress-acl-set")
        egr = itf.findall(f"{{{ACL_NS}}}egress-acl-sets/{{{ACL_NS}}}egress-acl-set")
        if ing and egr:
            return "binding the same request to ingress and egress is not supported"
        for b in ing + egr:
            bname = (b.findtext(f"{{{ACL_NS}}}set-name") or b.findtext(f"{{{ACL_NS}}}config/{{{ACL_NS}}}set-name") or "").strip()
            if bname and bname != name:
                return f"interface binding refers to acl-set '{bname}', request defines '{name}'"
    stages = {bool(itf.findall(f"{{{ACL_NS}}}egress-acl-sets/*")) for itf in bindings}
    if len(stages) > 1:
        return "mixed ingress/egress bindings in one request are not supported"
    return None


def check_values(config_el) -> Optional[str]:
    """After YANG validation: values that are valid YANG but cannot be translated exactly (would otherwise be
    dropped and broaden the rule) are rejected. Return None if every value can be translated."""
    for e in config_el.iter(f"{{{ACL_NS}}}acl-entry"):
        proto_el = e.find(f"{{{ACL_NS}}}ipv4/{{{ACL_NS}}}config/{{{ACL_NS}}}protocol")
        if proto_el is None:
            proto_el = e.find(f"{{{ACL_NS}}}ipv6/{{{ACL_NS}}}config/{{{ACL_NS}}}protocol")
        proto = None
        if proto_el is not None:
            proto = PROTOCOLS.get(_ident(proto_el.text))
            if proto is None:
                return f"protocol '{(proto_el.text or '').strip()}' is not supported (supported: 1, 6, 17)"
        ports = [p for p in ("source-port", "destination-port")
                 if e.find(f"{{{ACL_NS}}}transport/{{{ACL_NS}}}config/{{{ACL_NS}}}{p}") is not None]
        if ports and proto not in PORT_PROTOCOLS:
            return f"{'/'.join(ports)} requires protocol TCP (6) or UDP (17)"
    return None
