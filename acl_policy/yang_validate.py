"""
YANG validation of the <edit-config> payload against the OpenConfig ACL modules in ./yang (yangson).

What is checked (yangson ValidationScope.syntax, content type config):
  * every element is a data node of the loaded modules (unknown element / namespace -> invalid)
  * list structure and keys
  * leaf values against their YANG types: integer ranges, string patterns (e.g. oc-inet:ipv4-prefix),
    unions, enumerations, identityrefs (value must be derived from the identity base)
Not checked: `must`, leafref targets, `mandatory`, `unique`, min/max-elements -- these need the
complete datastore, which the PEP does not hold (the device stays authoritative for them).

`when` conditions are not evaluated by yangson here: OpenConfig writes them as string comparisons with
unprefixed identity names (e.g. ../../config/type='ACL_IPV4'), whose result depends on how an
identityref is turned into an XPath string (yangson: "openconfig-acl:ACL_IPV4" -> never equal).
The conditions that matter for the supported subset (ipv4 fields only in ACL_IPV4 sets, ipv6 only in
ACL_IPV6 sets) are enforced explicitly in acl_translate_spec.check_edit_config.

Fail closed: if yangson or the modules cannot be loaded, every edit-config is rejected.
"""
import json
import os
import re
import threading
import xml.etree.ElementTree as ET
from typing import Optional

YANG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "yang")
ROOT_MODULES = ("openconfig-acl",)

_lock = threading.Lock()
_dm = None
_load_error = None


def _module_closure(roots, yang_dir):
    """Names + namespaces of the root modules and everything they import (recursively)."""
    seen, todo = {}, list(roots)
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        path = os.path.join(yang_dir, f"{name}.yang")
        text = open(path, encoding="utf-8").read()
        ns = re.search(r'^\s*namespace\s+"?([^";\s]+)', text, re.M)
        if not ns:
            raise ValueError(f"no namespace in {path}")
        seen[name] = ns.group(1)
        todo += re.findall(r"^\s*import\s+([\w.-]+)", text, re.M)
    return seen


def _walk(node):
    yield node
    for c in getattr(node, "children", []):
        yield from _walk(c)


def _load():
    global _dm, _load_error
    with _lock:
        if _dm is not None or _load_error is not None:
            return
        try:
            from yangson import DataModel
            mods = _module_closure(ROOT_MODULES, YANG_DIR)
            lib = {"ietf-yang-library:modules-state": {"module-set-id": "pep-acl", "module": [
                {"name": n, "revision": "", "namespace": ns, "conformance-type": "implement"}
                for n, ns in sorted(mods.items())]}}
            dm = DataModel(json.dumps(lib), [YANG_DIR])
            for n in _walk(dm.schema):           # see module docstring: `when` handled in the spec check
                if getattr(n, "when", None) is not None:
                    n.when = None
            dm.schema._make_schema_patterns()
            _dm = dm
        except Exception as e:                   # fail closed
            _load_error = f"{type(e).__name__}: {e}"


def init() -> Optional[str]:
    """Load the data model now (called at start-up). Returns an error string if it could not be loaded."""
    _load()
    return _load_error


def _to_et(el):
    """lxml -> ElementTree; keeps the namespace of identityref prefixes, which ElementTree drops
    (yangson reads it from an 'xmlns:<prefix>' attribute, see yangson issue #79)."""
    e = ET.Element(el.tag)
    t = (el.text or "").strip()
    # leaf values without the surrounding whitespace of pretty-printed XML (e.g. a wrapped identityref)
    e.text = t if not any(isinstance(c.tag, str) for c in el) else el.text
    if ":" in t:
        p = t.split(":", 1)[0]
        if p in (el.nsmap or {}):
            e.set("xmlns:" + p, el.nsmap[p])
    for c in el:
        if isinstance(c.tag, str):               # skip comments / processing instructions
            e.append(_to_et(c))
    return e


def _message(exc) -> str:
    try:
        text = str(exc)
    except Exception:
        text = ""
    if not text or text == "None":
        text = repr(exc.args) if getattr(exc, "args", None) else ""
    return f"{type(exc).__name__}: {text}"[:300]


def validate_config(config_el) -> Optional[str]:
    """Return None if the <config> content is valid against the YANG modules, else the reason."""
    _load()
    if _dm is None:
        return f"YANG validator unavailable ({_load_error})"
    if not [c for c in config_el if isinstance(c.tag, str)]:
        return None                              # empty edit = valid no-op
    try:
        from yangson.enumerations import ContentType, ValidationScope
        inst = _dm.from_xml(_to_et(config_el))
        inst.validate(ValidationScope.syntax, ContentType.config)
        return None
    except Exception as e:
        return _message(e)
