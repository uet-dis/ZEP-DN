#!/usr/bin/env python3
"""
Runs the evaluation inside ONE code tree of the Secure Framework (old or new), in-process:
real NetconfSession + real NetconfGnmiAdapter, a fake gNMI client that emulates SONiC's
device-side RBAC (operator credential = read-only) and records every device write.

  python3 harness.py <tree> cases <out.json>
  python3 harness.py <tree> bench <out.json> [iterations]

Run with the working directory set to a scratch dir (the audit logger writes there).
"""
import json
import logging
import os
import statistics
import sys
import time
import types

TREE = os.path.abspath(sys.argv[1])
MODE, OUT = sys.argv[2], sys.argv[3]
sys.path.insert(0, TREE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.pop("SECURITY_BYPASS", None)
logging.disable(logging.CRITICAL)   # adapter logging is noise here; replies and device calls are what we judge

# the real gNMI client needs pygnmi/grpc; the adapter only needs the type -> stub it
for name in ("gnmi", "gnmi.gnmiclient"):
    m = types.ModuleType(name)
    m.__path__ = []
    m.SonicGnmiClient = object
    sys.modules[name] = m

import cases as C  # noqa: E402
from sam.role_policy import OnapRole, SonicRole  # noqa: E402
from netconf import netconf_session as ns_mod  # noqa: E402
from netconf_gnmi_adapter import NetconfGnmiAdapter  # noqa: E402

# no real sleeping (close-session waits 0.5 s in the server)
ns_mod.time = types.SimpleNamespace(**{n: getattr(time, n) for n in dir(time) if not n.startswith("_")})
ns_mod.time.sleep = lambda s: None


class FakeGnmi:
    """Device emulation: reads always work; writes only with the admin credential (GNMI_CLIENT_CERT roles)."""
    connected = True

    def __init__(self, role):
        self.role, self.writes, self.attempts = role, [], []

    def get_acl_tables(self, *a, **kw):
        return {"openconfig-acl:acl": {"acl-sets": {"acl-set": []}}}

    def _write(self, op, kw):
        self.attempts.append(op)
        if self.role != "admin":
            raise Exception("rpc error: code = PermissionDenied desc = user does not have access")
        self.writes.append({"op": op, **{k: v for k, v in kw.items() if isinstance(v, (str, int, list, type(None)))}})
        return True

    def create_advanced_acl_rule(self, *a, **kw):
        return self._write("create", kw)

    def delete_acl_table(self, *a, **kw):
        return self._write("delete", kw)


class FakeSocket:
    def __init__(self):
        self.sent = b""

    def sendall(self, data):
        self.sent += data if isinstance(data, bytes) else data.encode()

    def send(self, data):
        self.sendall(data)
        return len(data)


def make_session(role):
    ctx = types.SimpleNamespace(sonic_role=SonicRole(role), onap_role=OnapRole(role), client_addr=("127.0.0.1", 1),
                                client_cn=f"eval-{role}", allowed_sonic_roles=[SonicRole(role)])
    dev, sock = FakeGnmi(role), FakeSocket()
    adapter = NetconfGnmiAdapter(gnmi_client=dev, session_context=ctx)
    try:
        s = ns_mod.NetconfSession(sock, adapter, ("127.0.0.1", 1), session_context=ctx)
    except TypeError:                                   # old code: no session_context parameter
        s = ns_mod.NetconfSession(sock, adapter, ("127.0.0.1", 1))
    return s, dev, sock


def classify(raw: bytes):
    txt = raw.decode(errors="replace")
    if "<rpc-error" in txt:
        tag = txt.split("<error-tag>", 1)[1].split("<", 1)[0] if "<error-tag>" in txt else "?"
        return "error", tag
    if "<ok/>" in txt or "<ok />" in txt:
        return "ok", ""
    if "<data" in txt:
        return "data", ""
    return "none", ""


def run_cases():
    results = []
    for case in C.CASES:
        cid, group, desc, xml, _, _ = case
        for role in C.ROLES:
            s, dev, sock = make_session(role)
            real_stdout, sys.stdout = sys.stdout, open(os.devnull, "w")
            try:
                msgs = xml if isinstance(xml, list) else [xml]
                for i, m in enumerate(msgs):
                    if i == len(msgs) - 1:
                        sock.sent = b""              # judge the reply to the last request
                    s.handle_rpc(m)
                crash = ""
            except Exception as e:  # a crash is a finding, not a harness failure
                crash = f"{type(e).__name__}: {e}"[:120]
            finally:
                sys.stdout.close()
                sys.stdout = real_stdout
                if hasattr(s, "release_locks"):     # the case's session ends (releases its locks)
                    s.release_locks()
            kind, tag = classify(sock.sent)
            results.append({"id": cid, "group": group, "desc": desc, "role": role, "reply": kind, "error_tag": tag,
                            "device_attempts": len(dev.attempts), "device_writes": len(dev.writes),
                            "writes": dev.writes, "crash": crash})
    from sam.session_context import extract_onap_role_from_cert
    ident = []
    for cid, desc, ous, _ in C.IDENTITY_CASES:
        cert = None if ous is None else {"subject": tuple([(("commonName", "x"),)] + [(("organizationalUnitName", o),) for o in ous])}
        real_stdout, sys.stdout = sys.stdout, open(os.devnull, "w")
        try:
            r = extract_onap_role_from_cert(cert)
        finally:
            sys.stdout.close()
            sys.stdout = real_stdout
        ident.append({"id": cid, "desc": desc, "role": r.value if r else None})
    return {"cases": results, "identity": ident}


def stats(samples_us):
    s = sorted(samples_us)
    q = lambda p: s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))]
    return {"n": len(s), "mean_us": statistics.mean(s), "median_us": q(50), "p95_us": q(95), "p99_us": q(99),
            "max_rps_per_core": 1e6 / statistics.mean(s)}


def bench(iterations):
    from lxml import etree
    read_xml = C.CASES[0][3]                       # R1 get-config ACL
    write_xml = [c for c in C.CASES if c[0] == "W1"][0][3]
    out = {}

    def timeit(fn, n=iterations, warm=200):
        for _ in range(warm):
            fn()
        t = []
        for _ in range(n):
            t0 = time.perf_counter()
            fn()
            t.append((time.perf_counter() - t0) * 1e6)
        return stats(t)

    real_stdout, sys.stdout = sys.stdout, open(os.devnull, "w")
    try:
        # stage: parsing
        try:
            from sam.authz import AuthzPolicy, parse_rpc
            out["parse (hardened)|get-config"] = timeit(lambda: parse_rpc(read_xml))
            out["parse (hardened)|edit-config"] = timeit(lambda: parse_rpc(write_xml))
            pol, s0, _, _ = AuthzPolicy.load(), *make_session("admin")
            nsmap = s0.namespace_map
            r_root, w_root = parse_rpc(read_xml), parse_rpc(write_xml)
            out["authorize (decide)|get-config"] = timeit(lambda: pol.decide("admin", r_root, nsmap))
            out["authorize (decide)|edit-config"] = timeit(lambda: pol.decide("admin", w_root, nsmap))
            from acl_translate_spec import check_edit_config
            cfg = w_root.find(f"{{{C.NC}}}edit-config/{{{C.NC}}}config")
            out["translation check|edit-config"] = timeit(lambda: check_edit_config(cfg))
            try:
                import yang_validate
                if yang_validate.init() is None:
                    out["YANG validation|edit-config"] = timeit(lambda: yang_validate.validate_config(cfg))
            except ImportError:
                pass
        except ImportError:
            out["parse (default lxml)|get-config"] = timeit(lambda: etree.fromstring(read_xml.encode()))
            out["parse (default lxml)|edit-config"] = timeit(lambda: etree.fromstring(write_xml.encode()))
        # stage: translation + device call (instant fake device), via the adapter
        s, dev, sock = make_session("admin")
        w_root2 = etree.fromstring(write_xml.encode())
        out["translate to gNMI (adapter)|edit-config"] = timeit(lambda: (s.adapter.handle_edit_config(w_root2), dev.writes.clear()))
        # end-to-end inside the PEP (parse -> authorize -> translate/execute -> audit -> reply)
        for label, xml in (("get-config", read_xml), ("edit-config", write_xml)):
            def full():
                sock.sent = b""
                s.handle_rpc(xml)
                dev.writes.clear()
            out[f"full PEP request|{label}"] = timeit(full)
    finally:
        sys.stdout.close()
        sys.stdout = real_stdout
    return out


if __name__ == "__main__":
    data = run_cases() if MODE == "cases" else bench(int(sys.argv[4]) if len(sys.argv) > 4 else 3000)
    with open(OUT, "w") as f:
        json.dump(data, f, indent=1)
