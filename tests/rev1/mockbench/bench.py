#!/usr/bin/env python3
"""
Mock-gNMI benchmark of the PEP: the switch is replaced by a gNMI server that answers
immediately, the overlay and SDN-C are not on the path, and NETCONF/TLS clients drive the PEP directly.

  python3 tests/rev1/mockbench/bench.py --python <venv python with lxml/yangson/pygnmi/psutil>

* PEP = HEAD of the acl_policy repo (git archive), throw-away PKI (make_pki.sh), local ports only.
* CPU pinning: PEP, mock and load clients on disjoint cores (taskset / sched_setaffinity).
* Configurations: authz (normal) and bypass (SECURITY_BYPASS=1, authorization off);
  workloads: read (get-config ACL subtree -> gNMI Get), write (edit-config one ACL entry -> YANG validation,
  translation, gNMI Set), deny (edit-config to another YANG module -> access-denied, no device call).
* Closed loop: c concurrent NETCONF sessions (one outstanding request each), warm-up, fixed window, several runs.
* Also mock-direct: gNMI Get straight to the mock (backend-only control).
Writes a NEW directory tests/rev1/results/<timestamp>_mockbench/ (runs.csv, summary.csv, meta.json).
"""
import argparse
import warnings
warnings.filterwarnings("ignore")   # cryptography deprecation noise from pygnmi on Python 3.8
import csv
import json
import multiprocessing as mp
import os
import platform
import re
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]                      # Application_demo
sys.path.insert(0, str(ROOT / "tests/rev1/algorithm"))
import cases as C  # noqa: E402

EOM = b"]]>]]>"
T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228}
CASE = {c[0]: c[3] for c in C.CASES}
WORKLOADS = {"read": (CASE["R1"], "<data"), "write": (CASE["W1"], "<ok/>"), "deny": (CASE["W5"], "access-denied")}
NC_PORT, API_PORT, GNMI_PORT = 16514, 18080, 15051


def cores(spec):
    out = []
    for part in spec.split(","):
        a, _, b = part.partition("-")
        out += list(range(int(a), int(b or a) + 1))
    return out


# ------------------------------------------------------------------ load clients (one process per session)
def nc_session(pki, rpc, expect, client_cores, t_start, t_end, q):
    os.sched_setaffinity(0, client_cores)
    lat, err = [], 0
    try:
        ctx = ssl.create_default_context(cafile=f"{pki}/ca.crt")
        ctx.check_hostname = False
        ctx.load_cert_chain(f"{pki}/nc-client.crt", f"{pki}/nc-client.key")
        s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", NC_PORT), timeout=60))
        buf = b""
        while EOM not in buf:
            buf += s.recv(65536)
        s.sendall(f'<?xml version="1.0"?><hello xmlns="{C.NC}"><capabilities><capability>'
                  f'urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>'.encode() + EOM)
        msg = rpc.encode() + EOM
        while True:
            t0 = time.time()
            if t0 >= t_end:
                break
            s.sendall(msg)
            buf = b""
            while EOM not in buf:
                chunk = s.recv(65536)
                if not chunk:
                    raise ConnectionError("closed")
                buf += chunk
            t1 = time.time()
            if t_start <= t1 <= t_end:
                if expect in buf.split(EOM)[0].decode(errors="replace"):
                    lat.append((t1 - t0) * 1000)
                else:
                    err += 1
        s.close()
    except Exception:
        err += 1
    q.put((lat, err))


def gnmi_session(pki, client_cores, t_start, t_end, q):
    os.sched_setaffinity(0, client_cores)
    from pygnmi.client import gNMIclient
    lat, err = [], 0
    try:
        with gNMIclient(target=("127.0.0.1", str(GNMI_PORT)), path_cert=f"{pki}/gnmi-admin.crt", path_key=f"{pki}/gnmi-admin.key",
                        path_root=f"{pki}/ca.crt", override="sonic-gnmi-server") as gc:
            while True:
                t0 = time.time()
                if t0 >= t_end:
                    break
                gc.get(path=["openconfig-acl:acl/acl-sets"], target="OC-YANG")
                t1 = time.time()
                if t_start <= t1 <= t_end:
                    lat.append((t1 - t0) * 1000)
    except Exception:
        err += 1
    q.put((lat, err))


def cpu_s(proc):
    t = proc.cpu_times()
    return t.user + t.system


def measure(target, args, c, warm, window, pep, mock):
    import psutil
    q = mp.Queue()
    t_start = time.time() + 1.5 + warm
    t_end = t_start + window
    ps = [mp.Process(target=target, args=args + (t_start, t_end, q)) for _ in range(c)]
    for p in ps:
        p.start()
    time.sleep(max(0, t_start - time.time()))
    p0 = cpu_s(pep) if pep else 0
    m0 = cpu_s(mock)
    time.sleep(max(0, t_end - time.time()))
    p1 = cpu_s(pep) if pep else 0
    m1 = cpu_s(mock)
    rss = pep.memory_info().rss / 2**20 if pep else 0
    res = [q.get(timeout=120) for _ in ps]
    for p in ps:
        p.join(timeout=30)
    lat = [x for r in res for x in r[0]]
    err = sum(r[1] for r in res)
    n = len(lat)
    pct = (lambda k: statistics.quantiles(lat, n=100)[k - 1] if n >= 100 else (max(lat) if lat else float("nan")))
    return {"completed": n, "errors": err, "throughput_rps": n / window,
            "lat_mean_ms": statistics.fmean(lat) if lat else float("nan"),
            "lat_p50_ms": statistics.median(lat) if lat else float("nan"), "lat_p95_ms": pct(95), "lat_p99_ms": pct(99),
            "pep_cpu_cores": (p1 - p0) / window, "pep_cpu_ms_per_req": (p1 - p0) * 1000 / n if (pep and n) else float("nan"),
            "pep_rss_mb": rss, "mock_cpu_cores": (m1 - m0) / window}, lat


# ------------------------------------------------------------------ PEP / mock processes
def start_mock(py, pki, mock_cores, logdir):
    log = open(logdir / "mock.log", "w")
    p = subprocess.Popen(["taskset", "-c", mock_cores, py, str(HERE / "mock_gnmi.py"), "--port", str(GNMI_PORT),
                          "--cert", f"{pki}/gnmi-server.crt", "--key", f"{pki}/gnmi-server.key", "--ca", f"{pki}/ca.crt"],
                         stdout=log, stderr=subprocess.STDOUT)
    wait_port(GNMI_PORT)
    return p


def start_pep(py, tree, pki, pep_cores, logdir, label, bypass):
    env = dict(os.environ, AUDIT_HMAC_KEY_FILE=str(logdir / "audit.key"), PYTHONUNBUFFERED="1")
    env.pop("SECURITY_BYPASS", None)
    if bypass:
        env["SECURITY_BYPASS"] = "1"
    log = open(logdir / f"pep-{label}.log", "w")
    p = subprocess.Popen(["taskset", "-c", pep_cores, py, "app.py", "--port", str(NC_PORT), "--api-port", str(API_PORT),
                          "--sonic-host", "127.0.0.1", "--gnmi-port", str(GNMI_PORT), "--cert-dir", f"{pki}/certdir",
                          "--cert", f"{pki}/nc-server.crt", "--key", f"{pki}/nc-server.key", "--ca", f"{pki}/ca.crt"],
                         cwd=tree, env=env, stdout=log, stderr=subprocess.STDOUT)
    wait_port(NC_PORT)
    time.sleep(2)
    return p


def wait_port(port, timeout=60):
    t = time.time()
    while time.time() - t < timeout:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.5)
    raise RuntimeError(f"port {port} not listening")


def stop(p):
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=20)
    except subprocess.TimeoutExpired:
        p.kill()


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--levels", default="1,2,4,8,16,32,64")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--warmup", type=float, default=2)
    ap.add_argument("--window", type=float, default=10)
    ap.add_argument("--pep-cores", default="0-1")
    ap.add_argument("--mock-cores", default="2-5")
    ap.add_argument("--client-cores", default="6-31")
    ap.add_argument("--configs", default="authz,bypass")
    ap.add_argument("--label", default="mockbench")
    ap.add_argument("--out-root", default=str(ROOT / "tests/rev1/results"))
    a = ap.parse_args()
    import psutil

    out = Path(a.out_root) / f"{datetime.now().strftime('%Y%m%d-%H%M%S')}_{a.label}"
    out.mkdir(parents=True, exist_ok=False)
    work = Path(tempfile.mkdtemp(prefix="mockbench-"))
    pki, tree = work / "pki", work / "pep"
    subprocess.run(["bash", str(HERE / "make_pki.sh"), str(pki)], check=True, capture_output=True)
    tree.mkdir()
    commit = subprocess.run(["git", "-C", str(ROOT / "acl_policy"), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    subprocess.run(f"git -C {ROOT / 'acl_policy'} archive HEAD | tar -x -C {tree}", shell=True, check=True)
    levels = [int(x) for x in a.levels.split(",")]
    client_cores = cores(a.client_cores)
    rows, pooled = [], {}

    def record(config, workload, c, run, r, lat):
        row = {"config": config, "workload": workload, "concurrency": c, "run": run, **{k: round(v, 3) for k, v in r.items()}}
        rows.append(row)
        pooled.setdefault((config, workload, c), []).extend(lat)
        print(f"  {config:6s} {workload:11s} c={c:3d} run {run}: {r['throughput_rps']:8.1f} req/s  mean {r['lat_mean_ms']:8.2f} ms"
              f"  err {r['errors']}  pep {r['pep_cpu_cores']:.2f} cores ({r['pep_cpu_ms_per_req']:.2f} ms/req)", flush=True)

    mock = start_mock(a.python, pki, a.mock_cores, work)
    mock_ps = psutil.Process(mock.pid)
    try:
        for config in a.configs.split(","):
            bypass = config == "bypass"
            pep = start_pep(a.python, tree, pki, a.pep_cores, work, config, bypass)
            pep_ps = psutil.Process(pep.pid)
            for wl in (("read", "write") if bypass else ("read", "write", "deny")):
                rpc, expect = WORKLOADS[wl]
                for c in levels:
                    for run in range(1, a.runs + 1):
                        r, lat = measure(nc_session, (str(pki), rpc, expect, client_cores), c, a.warmup, a.window, pep_ps, mock_ps)
                        record(config, wl, c, run, r, lat)
            stop(pep)
        for c in (1, 8, 32):                                    # backend-only control
            for run in range(1, a.runs + 1):
                r, lat = measure(gnmi_session, (str(pki), client_cores), c, a.warmup, a.window, None, mock_ps)
                record("direct", "mock-get", c, run, r, lat)
    finally:
        stop(mock)
    counts = next((l for l in (work / "mock.log").read_text().splitlines() if l.startswith("mock gNMI counts")), "n/a")

    with open(out / "runs.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    summ = []
    for (config, wl, c), lat in pooled.items():
        rr = [r for r in rows if (r["config"], r["workload"], r["concurrency"]) == (config, wl, c)]
        x = [r["throughput_rps"] for r in rr]
        m = [r["lat_mean_ms"] for r in rr]
        ci = lambda v: T95.get(len(v) - 1, 1.96) * statistics.stdev(v) / len(v) ** 0.5 if len(v) > 1 else float("nan")
        q = statistics.quantiles(lat, n=100) if len(lat) >= 100 else [float("nan")] * 99
        summ.append({"config": config, "workload": wl, "concurrency": c, "runs": len(rr),
                     "throughput_rps": round(statistics.fmean(x), 2), "throughput_ci95": round(ci(x), 2),
                     "lat_mean_ms": round(statistics.fmean(m), 3), "lat_mean_ci95": round(ci(m), 3),
                     "lat_p50_ms": round(q[49], 3), "lat_p95_ms": round(q[94], 3), "lat_p99_ms": round(q[98], 3),
                     "errors": sum(r["errors"] for r in rr),
                     "pep_cpu_cores": round(statistics.fmean([r["pep_cpu_cores"] for r in rr]), 3),
                     "pep_cpu_ms_per_req": round(statistics.fmean([r["pep_cpu_ms_per_req"] for r in rr]), 3) if config != "direct" else "",
                     "pep_rss_mb_max": round(max(r["pep_rss_mb"] for r in rr), 1),
                     "mock_cpu_cores": round(statistics.fmean([r["mock_cpu_cores"] for r in rr]), 3),
                     "littles_law_rps": round(c / (statistics.fmean(m) / 1000), 2)})
    with open(out / "summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summ[0]))
        w.writeheader()
        w.writerows(summ)
    cpu = re.search(r"model name\s*:\s*(.*)", Path("/proc/cpuinfo").read_text())
    meta = {"created_utc": datetime.now(timezone.utc).isoformat(), "host": platform.node(), "cpu": cpu.group(1) if cpu else "",
            "python": subprocess.run([a.python, "--version"], capture_output=True, text=True).stdout.strip(),
            "acl_policy_commit": commit, "pep_cores": a.pep_cores, "mock_cores": a.mock_cores, "client_cores": a.client_cores,
            "levels": levels, "runs": a.runs, "warmup_s": a.warmup, "window_s": a.window,
            "workloads": {"read": "R1 get-config ACL subtree", "write": "W1 edit-config one ACL entry", "deny": "W5 edit-config openconfig-interfaces"},
            "mock_counts_at_end": counts, "work_dir": str(work)}
    (out / "meta.json").write_text(json.dumps(meta, indent=2))
    print(f"results -> {out}")


if __name__ == "__main__":
    mp.set_start_method("fork")
    main()
