"""
PEP-side authorization for NETCONF RPCs (default deny, fail closed).

The decision is taken *before* any translation or downstream gNMI call, on the parsed RPC:
    decide(role, rpc_root, ns_to_module) -> Decision

Rules (sam/authz_policy.json), modelled on NACM (RFC 8341):
    role -> allowed RPC names
    role -> data rules: (module-qualified top-level path, CRUD operations)
Anything not explicitly permitted is denied. Parsing problems are denied.

The SONiC gNMI roles (GNMI_CLIENT_CERT) stay in place as a second, independent layer.
"""
import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from lxml import etree

NC_NS = "urn:ietf:params:xml:ns:netconf:base:1.0"
NC_MON_NS = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"

# RPCs this server implements (anything else -> operation-not-supported). The server has no :candidate
# or :validate capability, so commit, discard-changes and validate are not implemented (RFC 6241 §8.3, §8.6).
BASE_RPCS = {"get", "get-config", "edit-config", "copy-config", "delete-config", "lock", "unlock",
             "close-session", "kill-session"}
MON_RPCS = {"get-schema"}

# Datastores the server implements: running only (no :candidate, no :startup capability)
SUPPORTED_DATASTORES = {"running"}

# edit-config operation -> CRUD operations it may perform (RFC 6241 §7.2)
OP_TO_CRUD = {
    "merge": {"create", "update"},
    "replace": {"create", "update", "delete"},
    "create": {"create"},
    "delete": {"delete"},
    "remove": {"delete"},
    "none": set(),
}

MAX_RPC_BYTES = 4 * 1024 * 1024

DEFAULT_POLICY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "authz_policy.json")


@dataclass
class Decision:
    permit: bool
    rpc: Optional[str]
    reason: str
    error_tag: str = "access-denied"          # RFC 6241 error-tag when denied
    error_type: str = "protocol"
    ops: Set[str] = field(default_factory=set)
    paths: List[str] = field(default_factory=list)


class RpcParseError(ValueError):
    pass


def parse_rpc(rpc_xml: str) -> etree._Element:
    """Hardened parse: no DTD/entities/network, size limit. Raises RpcParseError (caller fails closed)."""
    data = rpc_xml.encode("utf-8") if isinstance(rpc_xml, str) else rpc_xml
    if len(data) > MAX_RPC_BYTES:
        raise RpcParseError("rpc too large")
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise RpcParseError("DTD/entity declarations are not allowed")
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False,
                             huge_tree=False, remove_pis=True)
    try:
        return etree.fromstring(data, parser)
    except etree.XMLSyntaxError as e:
        raise RpcParseError(f"malformed XML: {e}") from None


def rpc_name(root: etree._Element) -> Optional[str]:
    """Name of the single operation element directly under <rpc> (namespace checked)."""
    if root.tag != f"{{{NC_NS}}}rpc":
        return None
    children = [c for c in root if isinstance(c.tag, str)]
    if len(children) != 1:
        return None
    q = etree.QName(children[0])
    if q.namespace == NC_NS and q.localname in BASE_RPCS:
        return q.localname
    if q.namespace == NC_MON_NS and q.localname in MON_RPCS:
        return q.localname
    return f"{{{q.namespace}}}{q.localname}"   # unknown / foreign operation


def target_datastores(op_el: etree._Element) -> Set[str]:
    """Datastore names under <target> of edit-config/lock/unlock (empty set if absent)."""
    target = op_el.find(f"{{{NC_NS}}}target")
    return {etree.QName(c).localname for c in target if isinstance(c.tag, str)} if target is not None else set()


def _module_path(el: etree._Element, ns_to_module: Dict[str, str]) -> str:
    q = etree.QName(el)
    module = ns_to_module.get(q.namespace) or ns_to_module.get((q.namespace or "").split("?")[0])
    return f"{module or 'unknown'}:{q.localname}"


def _edit_config_ops(op_el: etree._Element) -> Set[str]:
    default_op = (op_el.findtext(f"{{{NC_NS}}}default-operation") or "merge").strip()
    config = op_el.find(f"{{{NC_NS}}}config")
    explicit = set()
    if config is not None:
        for node in config.iter():
            if not isinstance(node.tag, str):
                continue
            op = node.get(f"{{{NC_NS}}}operation")
            if op:
                explicit.add(op.strip())
    crud = set()
    for op in ({default_op} | explicit):
        if op not in OP_TO_CRUD:
            raise RpcParseError(f"unknown edit operation '{op}'")
        crud |= OP_TO_CRUD[op]
    return crud


def _data_paths(op_el: etree._Element, rpc: str, ns_to_module: Dict[str, str]) -> List[str]:
    if rpc == "edit-config":
        holder = op_el.find(f"{{{NC_NS}}}config")
    else:  # get / get-config
        holder = op_el.find(f"{{{NC_NS}}}filter")
        if holder is not None and holder.get("type", "subtree") != "subtree":
            return ["*"]                       # xpath filter: treat as a read of everything
    if holder is None:
        return ["*"]
    paths = [_module_path(c, ns_to_module) for c in holder if isinstance(c.tag, str)]
    return paths or ["*"]


class AuthzPolicy:
    def __init__(self, rules: dict):
        if rules.get("default", "deny") != "deny":
            raise ValueError("only default-deny policies are supported")
        self.roles = rules.get("roles", {})

    @classmethod
    def load(cls, path: str = DEFAULT_POLICY_FILE) -> "AuthzPolicy":
        with open(path) as f:
            return cls(json.load(f))

    def _data_allowed(self, role_rules: dict, path: str, ops: Set[str]) -> bool:
        for rule in role_rules.get("data", []):
            rp = rule.get("path")
            if (rp == "*" or rp == path) and ops <= set(rule.get("ops", [])):
                return True
        return False

    def decide(self, role: Optional[str], root: etree._Element, ns_to_module: Dict[str, str]) -> Decision:
        try:
            rpc = rpc_name(root)
            if rpc is None:
                return Decision(False, None, "not a single-operation <rpc>", "malformed-message", "rpc")
            if rpc.startswith("{"):
                return Decision(False, rpc, "operation not supported", "operation-not-supported", "protocol")
            role_rules = self.roles.get(role or "")
            if not role_rules:
                return Decision(False, rpc, f"unknown role '{role}'")
            if rpc not in role_rules.get("rpcs", []):
                return Decision(False, rpc, f"rpc '{rpc}' not allowed for role '{role}'")
            op_el = next(c for c in root if isinstance(c.tag, str))
            if rpc in ("get", "get-config"):
                ops, paths = {"read"}, _data_paths(op_el, rpc, ns_to_module)
            elif rpc == "edit-config":
                stores = target_datastores(op_el)
                if stores and not stores <= SUPPORTED_DATASTORES:
                    return Decision(False, rpc, f"datastore {sorted(stores)} not supported", "operation-not-supported")
                allowed_stores = set(role_rules.get("edit_targets", ["running"]))
                if not stores or not stores <= allowed_stores:
                    return Decision(False, rpc, f"edit target {sorted(stores)} not allowed")
                ops, paths = _edit_config_ops(op_el), _data_paths(op_el, rpc, ns_to_module)
            elif rpc in ("lock", "unlock"):
                stores = target_datastores(op_el)
                if len(stores) != 1 or not stores <= SUPPORTED_DATASTORES:
                    return Decision(False, rpc, f"{rpc} target {sorted(stores)} not supported", "operation-not-supported")
                return Decision(True, rpc, "rpc allowed")
            else:
                return Decision(True, rpc, "rpc allowed")
            for p in paths:
                if not self._data_allowed(role_rules, p, ops):
                    return Decision(False, rpc, f"{sorted(ops)} on '{p}' not allowed for role '{role}'",
                                    ops=ops, paths=paths)
            return Decision(True, rpc, "allowed", ops=ops, paths=paths)
        except RpcParseError as e:
            return Decision(False, None, str(e), "malformed-message", "rpc")
        except Exception as e:  # fail closed on anything unexpected
            return Decision(False, None, f"authorization error: {type(e).__name__}", "operation-failed", "application")
