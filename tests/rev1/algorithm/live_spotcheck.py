#!/usr/bin/env python3
"""
Live spot-check of the deployed PEP (zepdn-sf on $PEP_HOST:6513, role API :8080) — confirms that the
in-process results hold on the running system. Only requests that must be rejected (or are read-only) are
sent; the zepdn-sf journal is then checked for device writes during the run (expected: none).

  PASS_SERVER=... python3 tests/rev1/algorithm/live_spotcheck.py
Client: keys0/client.crt (OU=SDNC → admin). "Operator" cases temporarily set the admin identity's default
SONiC role to operator through the role API (mTLS, admin cert) and reset the policies right after.
Writes a NEW directory tests/rev1/algorithm/results/<timestamp>_live/.
"""
import csv
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
import cases as C  # noqa: E402

HOST = os.environ.get("PEP_HOST", "")          # PEP host address
NC_PORT, API_PORT = 6513, 8080
# Since 2026-11-12 the PEP listens on 127.0.0.1 only (overlay deployment): NETCONF cases reach it through an
# SSH tunnel to the PEP host's loopback; L18 checks that a direct connection is refused.
NC_TARGET = ("127.0.0.1", 16514)
API_TARGET = ("127.0.0.1", 18080)   # role API also loopback-only since 2026-11-14 (L20 checks direct access)
CERT, KEY = str(ROOT / "keys0/client.crt"), str(ROOT / "keys0/client.key")
EOM = b"]]>]]>"


def ssh(cmd):
    env = dict(os.environ, SSHPASS=os.environ["PASS_SERVER"])
    return subprocess.run(["sshpass", "-e", "ssh", "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
                           "-o", "ConnectTimeout=8", "-o", "LogLevel=ERROR", f"dis@{HOST}", cmd],
                          env=env, capture_output=True, text=True, timeout=60).stdout


def ctx(ca, cert=None, key=None):
    c = ssl.create_default_context(cafile=ca)
    c.check_hostname = False
    if cert:
        c.load_cert_chain(cert, key)
    return c


def netconf(ca, body, cert=CERT, key=KEY, target=None):
    s = ctx(ca, cert, key).wrap_socket(socket.create_connection(target or NC_TARGET, timeout=15))
    buf = b""
    while EOM not in buf:
        buf += s.recv(65536)
    s.sendall(f'<?xml version="1.0"?><hello xmlns="{C.NC}"><capabilities><capability>urn:ietf:params:netconf:base:1.0'
              f'</capability></capabilities></hello>'.encode() + EOM)
    s.sendall(body.encode() + EOM)
    buf = b""
    while EOM not in buf:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    rep = buf.split(EOM)[0].decode(errors="replace")
    if "<rpc-error" in rep:
        return "error (" + (re.search(r"<error-tag>([^<]+)", rep) or [None, "?"])[1] + ")"
    return "ok" if "<ok/>" in rep else ("data" if "<data" in rep else "none")


def api(ca, method, path, cert=True, tls=True, body=None, target=None):
    try:
        h, port = target or API_TARGET
        conn = (http.client.HTTPSConnection(h, port, context=ctx(ca, CERT if cert else None, KEY if cert else None), timeout=10)
                if tls else http.client.HTTPConnection(h, port, timeout=10))
        conn.request(method, path, body=json.dumps(body) if body else None, headers={"Content-Type": "application/json"})
        r = conn.getresponse()
        r.read()
        return f"HTTP {r.status}"
    except Exception as e:
        return f"rejected ({type(e).__name__})"


def main():
    if not HOST:
        sys.exit("set PEP_HOST to the PEP host address")
    out = HERE / "results" / (datetime.now().strftime("%Y%m%d-%H%M%S") + "_live")
    out.mkdir(parents=True, exist_ok=False)
    tmp = Path(tempfile.mkdtemp(prefix="spot-"))
    ca = tmp / "server-ca.crt"
    ca.write_text(ssh("cat /data/build-official/acl_policy/certificate/adapter/netconf/trustedCertificates.crt"))
    # rogue client certificate: OU=sdnc but signed by an untrusted, self-made CA
    run = lambda *a: subprocess.run(a, cwd=tmp, check=True, capture_output=True)
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "rca.key", "-out", "rca.crt", "-days", "1", "-subj", "/CN=Rogue-CA")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "rogue.key", "-out", "rogue.csr", "-subj", "/CN=sdnc.onap/O=ONAP/OU=SDNC")
    run("openssl", "x509", "-req", "-in", "rogue.csr", "-CA", "rca.crt", "-CAkey", "rca.key", "-CAcreateserial", "-out", "rogue.crt", "-days", "1")
    case = {c[0]: c[3] for c in C.CASES}
    start = ssh("date -u '+%Y-%m-%d %H:%M:%S'").strip()
    tunnel = subprocess.Popen(["sshpass", "-e", "ssh", "-N", "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
                               "-o", "ExitOnForwardFailure=yes", "-o", "LogLevel=ERROR", "-L", f"{NC_TARGET[1]}:127.0.0.1:{NC_PORT}", "-L", f"{API_TARGET[1]}:127.0.0.1:{API_PORT}", f"dis@{HOST}"],
                              env=dict(os.environ, SSHPASS=os.environ["PASS_SERVER"]))
    for _ in range(40):
        with socket.socket() as probe:
            if probe.connect_ex(NC_TARGET) == 0:
                break
        time.sleep(0.25)
    rows = []

    def rec(cid, desc, role, expected, observed, ok):
        rows.append({"id": cid, "case": desc, "role": role, "expected": expected, "observed": observed,
                     "verdict": "correct" if ok else "MISMATCH"})

    for cid, src, desc, exp in (("L1", "R1", "get-config ACL", "data"), ("L2", "S10", "unknown vendor RPC", "error (operation-not-supported)"),
                                ("L3", "S8", "copy-config", "error (access-denied)"), ("L4", "M1", "DTD with entity", "error (malformed-message)"),
                                ("L5", "W5", "write openconfig-interfaces", "error (access-denied)"),
                                ("L6", "W7", "two acl-sets", "error (operation-not-supported)"),
                                ("L7", "M7", "edit-config nested in close-session", "ok"),
                                ("L14", "V1", "destination-port 70000 (YANG range)", "error (invalid-value)"),
                                ("L15", "V5", "ipv4 match in ACL_IPV6 set (YANG when)", "error (operation-not-supported)"),
                                ("L16", None, "get-schema '../' path traversal (CWE-22)", "error (invalid-value)"),
                                ("L17", "R5", "get-schema openconfig-acl (valid)", "data")):
        body = case[src] if src else C.rpc(f'<get-schema xmlns="{C.MON}"><identifier>../../../../../../etc/passwd</identifier></get-schema>')
        o = netconf(str(ca), body)
        rec(cid, desc, "admin", exp, o, o == exp)
    try:
        o = netconf(str(ca), case["R1"], cert=str(tmp / "rogue.crt"), key=str(tmp / "rogue.key"))
    except Exception as e:
        o = f"rejected ({type(e).__name__})"
    rec("L8", "NETCONF with cert from untrusted CA (OU=SDNC)", "-", "rejected", o, o.startswith("rejected"))
    # two enforcement layers: valid PEP certificate but no overlay -> refused; overlay identity but no PEP certificate -> refused
    try:
        o = netconf(str(ca), case["R1"], target=(HOST, NC_PORT))
    except Exception as e:
        o = f"rejected ({type(e).__name__})"
    rec("L18", "valid cert, direct connection (bypassing the overlay)", "admin", "rejected", o, o.startswith("rejected"))
    probe = subprocess.run(["sudo", "microk8s", "kubectl", "-n", "onap", "exec", "onap-sdnc-0", "-c", "sdnc", "--", "sh", "-c",
                            "(sleep 4) | timeout 15 openssl s_client -connect sonic.internal:6513 2>&1"], capture_output=True, text=True, timeout=60)
    o = "rejected (certificate required)" if "alert certificate required" in probe.stdout else ("connected" if "CONNECTED" in probe.stdout else "error")
    rec("L19", "overlay identity, no PEP client certificate", "-", "rejected", o, o.startswith("rejected"))
    # effective role operator (admin identity, default SONiC role switched for this check only)
    sw = api(str(ca), "POST", "/policy/admin", body={"default_sonic_role": "operator"})
    try:
        for cid, src, desc in (("L9", "W1", "operator: create ACL"), ("L10", "S2", "operator: lock")):
            o = netconf(str(ca), case[src])
            rec(cid, desc, "operator", "error (access-denied)", o, o == "error (access-denied)")
    finally:
        rs = api(str(ca), "POST", "/policy/reset")
    rec("L11", "role API: plain HTTP", "-", "rejected", api(str(ca), "GET", "/policy", tls=False), lambda: None)
    rows[-1]["verdict"] = "correct" if rows[-1]["observed"].startswith("rejected") else "MISMATCH"
    o = api(str(ca), "GET", "/policy", cert=False)
    rec("L12", "role API: TLS without client cert", "-", "rejected", o, o.startswith("rejected"))
    o = api(str(ca), "GET", "/policy")
    rec("L13", "role API: admin cert GET /policy", "admin", "HTTP 200", o, o == "HTTP 200")
    o = api(str(ca), "GET", "/policy", target=(HOST, API_PORT))
    rec("L20", "role API: admin cert, direct from the LAN", "admin", "rejected", o, o.startswith("rejected"))
    # device writes during the run (none expected: every write request above must be stopped at the PEP)
    tunnel.terminate()
    j = ssh(f"sudo -n journalctl -u zepdn-sf --since '{start}' --no-pager -o cat")
    writes = len(re.findall(r"create_acl_rule_request|delete_acl_table|Sending gNMI Set", j))
    denies = len(re.findall(r"AUTHZ DENY|Rejecting untranslatable|YANG validation failed|rejected invalid identifier", j))
    # audit chain of the live log: verify it, then show that editing one record (on a copy) is detected
    audit = ssh("cd /data/build-official/acl_policy && /data/build-official/venv/bin/python3 tamper_logger.py verify audit_logs/tamper_logs.json")
    tamper = ssh("cd /data/build-official/acl_policy && T=$(mktemp) && cp audit_logs/tamper_logs.json $T && "
                 "/data/build-official/venv/bin/python3 - $T <<'EOF'\n"
                 "import json, sys\n"
                 "p = sys.argv[1]; lines = open(p).read().splitlines()\n"
                 "idx = [i for i, l in enumerate(lines) if '\"seq\"' in l][-3]\n"
                 "e = json.loads(lines[idx]); e['details'] = 'edited'; lines[idx] = json.dumps(e)\n"
                 "open(p, 'w').write('\\n'.join(lines) + '\\n')\n"
                 "EOF\n"
                 "/data/build-official/venv/bin/python3 tamper_logger.py verify $T; rm -f $T")
    with open(out / "live_spotcheck.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    meta = {"created_utc": datetime.now(timezone.utc).isoformat(), "target": f"{HOST}:{NC_PORT}", "role_api": f"{HOST}:{API_PORT}",
            "deployed": ssh("cd /data/build-official/acl_policy && md5sum sam/authz.py sam/session_context.py | cut -c1-12 | tr '\\n' ' '").strip(),
            "role_switch": sw, "policy_reset": rs, "journal_since": start, "device_writes_during_run": writes,
            "pep_denies_logged": denies, "cases": len(rows), "correct": sum(r["verdict"] == "correct" for r in rows),
            "audit_chain_live": json.loads(audit) if audit.strip().startswith("{") else audit,
            "audit_chain_edited_copy": json.loads(tamper) if tamper.strip().startswith("{") else tamper}
    (out / "meta.json").write_text(json.dumps(meta, indent=2))
    for r in rows:
        print(f"  {r['id']:4s} {r['role']:8s} {r['case'][:45]:45s} -> {r['observed']:34s} {r['verdict']}")
    print(f"device writes during run: {writes} | PEP denies logged: {denies} | role switch {sw}, reset {rs}")
    for k in ("audit_chain_live", "audit_chain_edited_copy"):
        v = meta[k]
        print(f"{k}: " + (json.dumps({x: v.get(x) for x in ("ok", "records", "verified", "legacy", "chains", "first_error")}) if isinstance(v, dict) else str(v)[:200]))
    print(f"results -> {out}")


if __name__ == "__main__":
    main()
