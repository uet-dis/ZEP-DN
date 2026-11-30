#!/usr/bin/env python3
"""
Denial-of-service test of the PEP in isolation. Same setup as bench.py: PEP = git archive
of acl_policy HEAD, mock gNMI device, throw-away PKI, loopback ports, CPU pinning. The PEP runs with the open-file
soft limit of the deployed service (zepdn-sf: LimitNOFILE soft 1024).

  python3 tests/rev1/mockbench/dos.py --python <venv python with lxml/yangson/pygnmi/psutil>

Each run: baseline B s -> attack A s -> recovery R s, with a fresh PEP, while a legitimate controller is measured:
  * existing session: one established NETCONF session, one get-config every 20 ms, 10-s reply timeout
  * new sessions:     one fresh connect + TLS + hello + get-config per second, 10-s deadline
Attacker capabilities (the overlay admits only enrolled identities; without one the PEP is unreachable, which the
live check on the deployed testbed shows):
  overlay identity only, no PEP client certificate:
    tcp-idle       k TCP connections that never start TLS
    tls-nocert     n processes repeating TLS handshakes without a client certificate
  overlay identity and a valid client certificate (compromised controller / insider):
    idle-sessions  N established sessions kept idle
    flood-<wl>     F closed-loop sessions sending read / write / deny requests
    unterminated   one session streaming bytes without an end-of-message marker
Writes a NEW directory tests/rev1/results/<ts>_dos/ (phases.csv, summary.csv, meta.json).
Watchdog: the PEP is killed if its RSS exceeds --rss-cap-mb (protects the shared host).
"""
import argparse
import csv
import json
import multiprocessing as mp
import os
import platform
import re
import resource
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bench as B  # noqa: E402  (PKI, mock, ports, workloads)

C, EOM, NC_PORT = B.C, B.EOM, B.NC_PORT
HELLO = (f'<?xml version="1.0"?><hello xmlns="{C.NC}"><capabilities><capability>'
         f'urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>').encode() + EOM
READ_RPC, READ_OK = B.WORKLOADS["read"]
NOFILE_SOFT = 1024


# ------------------------------------------------------------------ client helpers
def tls_ctx(pki, cert=True):
    c = ssl.create_default_context(cafile=f"{pki}/ca.crt")
    c.check_hostname = False
    if cert:
        c.load_cert_chain(f"{pki}/nc-client.crt", f"{pki}/nc-client.key")
    return c


def recv_msg(s, deadline):
    buf = b""
    while EOM not in buf:
        s.settimeout(max(0.01, deadline - time.time()))
        ch = s.recv(65536)
        if not ch:
            raise ConnectionError("closed")
        buf += ch
    return buf.split(EOM)[0]


def open_session(pki, timeout):
    d = time.time() + timeout
    raw = socket.create_connection(("127.0.0.1", NC_PORT), timeout=timeout)
    try:
        s = tls_ctx(pki).wrap_socket(raw)
        recv_msg(s, d)                      # server hello
        s.sendall(HELLO)
        return s
    except Exception:
        raw.close()
        raise


def request(s, rpc, expect, timeout):
    t0 = time.time()
    s.settimeout(timeout)
    s.sendall(rpc.encode() + EOM)
    r = recv_msg(s, t0 + timeout)
    return expect in r.decode(errors="replace")


# ------------------------------------------------------------------ legitimate controller (victim)
def victim_existing(pki, cores, t_from, t_end, q, period=0.02, timeout=10):
    os.sched_setaffinity(0, cores)
    ev, s = [], None
    try:
        s = open_session(pki, timeout)
    except Exception:
        s = None
    time.sleep(max(0, t_from - time.time()))
    while time.time() < t_end:
        t0 = time.time()
        try:
            if s is None:
                s = open_session(pki, timeout)
                t0 = time.time()
            ok = request(s, READ_RPC, READ_OK, timeout)
            ev.append((t0, (time.time() - t0) * 1000, ok))
        except Exception:
            ev.append((t0, None, False))
            try:
                s.close()
            except Exception:
                pass
            s = None
        time.sleep(max(0, t0 + period - time.time()))
    q.put(("existing", ev))


def victim_new(pki, cores, t_from, t_end, q, every=1.0, deadline=10):
    os.sched_setaffinity(0, cores)
    ev, lock, ths = [], threading.Lock(), []

    def one(t0):
        ok = False
        try:
            s = open_session(pki, deadline)
            ok = request(s, READ_RPC, READ_OK, max(0.01, t0 + deadline - time.time()))
            s.close()
        except Exception:
            ok = False
        dt = (time.time() - t0) * 1000
        ok = ok and dt <= deadline * 1000
        with lock:
            ev.append((t0, dt if ok else None, ok))

    nxt = t_from
    time.sleep(max(0, nxt - time.time()))
    while nxt < t_end:
        th = threading.Thread(target=one, args=(nxt,), daemon=True)
        th.start()
        ths.append(th)
        nxt += every
        time.sleep(max(0, nxt - time.time()))
    for th in ths:
        th.join(timeout=deadline + 3)
    q.put(("new", ev))


# ------------------------------------------------------------------ attackers
def atk_tcp_idle(pki, cores, t_start, t_end, q, k=1):
    os.sched_setaffinity(0, cores)
    time.sleep(max(0, t_start - time.time()))
    ss = []
    for _ in range(k):
        try:
            ss.append(socket.create_connection(("127.0.0.1", NC_PORT), timeout=5))
        except Exception:
            pass
    time.sleep(max(0, t_end - time.time()))
    for s in ss:
        s.close()
    q.put(("attack", {"tcp_connections": len(ss)}))


def atk_tls_nocert(pki, cores, t_start, t_end, q):
    os.sched_setaffinity(0, cores)
    c = tls_ctx(pki, cert=False)
    n = accepted = 0
    time.sleep(max(0, t_start - time.time()))
    while time.time() < t_end:
        raw = None
        try:
            raw = socket.create_connection(("127.0.0.1", NC_PORT), timeout=5)
            s = c.wrap_socket(raw)
            if s.recv(1):                    # TLS 1.3: the server's rejection arrives after the client handshake
                accepted += 1
        except Exception:
            pass
        finally:
            if raw is not None:
                raw.close()
        n += 1
    q.put(("attack", {"handshakes": n, "sessions_without_cert": accepted}))


def atk_idle_sessions(pki, cores, t_start, t_end, q, n=200):
    os.sched_setaffinity(0, cores)
    time.sleep(max(0, t_start - time.time()))
    ss, fail = [], 0
    for _ in range(n):
        if time.time() >= t_end:
            break
        try:
            ss.append(open_session(pki, 5))
        except Exception:
            fail += 1
    opened = time.time() - t_start
    time.sleep(max(0, t_end - time.time()))
    for s in ss:
        s.close()
    q.put(("attack", {"sessions_opened": len(ss), "session_failures": fail, "open_time_s": round(opened, 1)}))


def atk_flood(pki, cores, t_start, t_end, q, wl="read"):
    os.sched_setaffinity(0, cores)
    rpc, expect = B.WORKLOADS[wl]
    n = err = 0
    try:
        s = open_session(pki, 10)
        time.sleep(max(0, t_start - time.time()))
        while time.time() < t_end:
            if request(s, rpc, expect, 30):
                n += 1
            else:
                err += 1
        s.close()
    except Exception:
        err += 1
    q.put(("attack", {"requests": n, "unexpected_replies": err}))


def atk_unterminated(pki, cores, t_start, t_end, q, cap_mb=2048):
    os.sched_setaffinity(0, cores)
    chunk = b"A" * 65536                     # no ]]>]]> marker, never a complete message
    sent = 0
    try:
        s = open_session(pki, 10)
        time.sleep(max(0, t_start - time.time()))
        s.settimeout(1)
        while time.time() < t_end and sent < cap_mb * 2**20:
            try:
                sent += s.send(chunk)
            except socket.timeout:
                continue
        s.close()
    except Exception:
        pass
    q.put(("attack", {"bytes_sent_mb": round(sent / 2**20, 1)}))


TESTS = {   # name: (attacker, processes, kwargs, attack window s)
    "tcp-idle-1": (atk_tcp_idle, 1, {"k": 1}, 20),
    "tls-nocert-8": (atk_tls_nocert, 8, {}, 20),
    "idle-sessions-200": (atk_idle_sessions, 1, {"n": 200}, 30),
    "idle-sessions-1100": (atk_idle_sessions, 1, {"n": 1100}, 30),
    "flood-read-8": (atk_flood, 8, {"wl": "read"}, 20),
    "flood-read-64": (atk_flood, 64, {"wl": "read"}, 20),
    "flood-write-64": (atk_flood, 64, {"wl": "write"}, 20),
    "flood-deny-64": (atk_flood, 64, {"wl": "deny"}, 20),
    "unterminated-1": (atk_unterminated, 1, {}, 20),
}


# ------------------------------------------------------------------ PEP with the deployed fd limit
def start_pep(py, tree, pki, pep_cores, logdir, label):
    env = dict(os.environ, AUDIT_HMAC_KEY_FILE=str(logdir / "audit.key"), PYTHONUNBUFFERED="1")
    env.pop("SECURITY_BYPASS", None)
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    log = open(logdir / f"pep-{label}.log", "w")
    p = subprocess.Popen(["taskset", "-c", pep_cores, py, "app.py", "--port", str(NC_PORT), "--api-port", str(B.API_PORT),
                          "--sonic-host", "127.0.0.1", "--gnmi-port", str(B.GNMI_PORT), "--cert-dir", f"{pki}/certdir",
                          "--cert", f"{pki}/nc-server.crt", "--key", f"{pki}/nc-server.key", "--ca", f"{pki}/ca.crt"],
                         cwd=tree, env=env, stdout=log, stderr=subprocess.STDOUT,
                         preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (NOFILE_SOFT, hard)))
    B.wait_port(NC_PORT)
    time.sleep(2)
    return p


def dir_bytes(d):
    return sum(f.stat().st_size for f in Path(d).glob("*") if f.is_file()) if Path(d).exists() else 0


def phase_stats(ev, a, b):
    sel = [e for e in ev if a <= e[0] < b]
    lat = sorted(e[1] for e in sel if e[2])
    pct = (lambda k: statistics.quantiles(lat, n=100)[k - 1] if len(lat) >= 100 else (lat[-1] if lat else float("nan")))
    return {"n": len(sel), "ok": sum(1 for e in sel if e[2]),
            "p50_ms": statistics.median(lat) if lat else float("nan"), "p99_ms": pct(99),
            "max_ms": lat[-1] if lat else float("nan")}


def outage(ev, a, b):
    """Longest interval in [a, b] without a successful completion (completion time = start + latency)."""
    done = sorted(e[0] + e[1] / 1000 for e in ev if e[2] and a <= e[0] + e[1] / 1000 <= b)
    pts = [a] + done + [b]
    return max(y - x for x, y in zip(pts, pts[1:]))


def done_in(ev, a, b):
    return sum(1 for e in ev if e[2] and a <= e[0] + e[1] / 1000 < b)


def run_one(a, name, run, tree, pki, work, client_cores, vict_cores):
    import psutil
    fn, procs, kw, A = TESTS[name]
    label = f"{name}-r{run}"
    pep = start_pep(a.python, tree, pki, a.pep_cores, work, label)
    ps = psutil.Process(pep.pid)
    audit_dir = tree / "audit_logs"
    q = mp.Queue()
    t0 = time.time() + 2
    bounds = [t0, t0 + a.baseline, t0 + a.baseline + A, t0 + a.baseline + A + a.recovery]
    vs = [mp.Process(target=victim_existing, args=(str(pki), vict_cores, bounds[0], bounds[3], q)),
          mp.Process(target=victim_new, args=(str(pki), vict_cores, bounds[0], bounds[3], q))]
    ats = [mp.Process(target=fn, args=(str(pki), client_cores, bounds[1], bounds[2], q), kwargs=kw) for _ in range(procs)]
    for p in vs + ats:
        p.start()
    samples, marks, killed = [], {}, False
    nb = 0
    while time.time() < bounds[3] + 1:
        now = time.time()
        try:
            ct = ps.cpu_times()
            s = {"t": now, "cpu": ct.user + ct.system, "rss": ps.memory_info().rss / 2**20,
                 "threads": ps.num_threads(), "fds": ps.num_fds(), "audit": dir_bytes(audit_dir)}
        except psutil.Error:
            s = {"t": now, "cpu": None, "rss": None, "threads": None, "fds": None, "audit": dir_bytes(audit_dir)}
        samples.append(s)
        while nb < 4 and now >= bounds[nb]:
            marks[nb] = s
            nb += 1
        if s["rss"] and s["rss"] > a.rss_cap_mb and not killed:
            pep.kill()
            killed = True
        time.sleep(0.25)
    res = {"existing": [], "new": [], "attack": []}
    for _ in vs + ats:
        try:
            k, v = q.get(timeout=60)
            res[k].append(v) if k == "attack" else res[k].extend(v)
        except Exception:
            break
    for p in vs + ats:
        p.join(timeout=15)
        if p.is_alive():
            p.kill()
    alive = pep.poll() is None
    B.stop(pep) if alive else None
    log = (work / f"pep-{label}.log")
    txt = log.read_text(errors="replace") if log.exists() else ""
    logstat = {"log_mb": round(len(txt) / 2**20, 1), "emfile_errors": txt.count("Too many open files"),
               "tls_failures": txt.count("TLS handshake FAILED")}
    (work / f"pep-{label}.tail").write_text("\n".join(txt.splitlines()[-300:]))
    if log.exists() and log.stat().st_size > 32 * 2**20:
        log.unlink()                         # full log can be large (EMFILE loop, floods); the tail is kept
    att = {}
    for d in res["attack"]:
        for k, v in d.items():
            att[k] = att.get(k, 0) + v if isinstance(v, (int, float)) and not k.endswith("_s") else max(att.get(k, 0), v)
    rows = []
    for i, ph in enumerate(("baseline", "attack", "recovery")):
        a0, a1 = bounds[i], bounds[i + 1]
        win = [s for s in samples if a0 <= s["t"] < a1 and s["rss"] is not None]
        m0, m1 = marks.get(i), marks.get(i + 1)
        cpu = ((m1["cpu"] - m0["cpu"]) / (m1["t"] - m0["t"])) if (m0 and m1 and m0["cpu"] is not None and m1["cpu"] is not None) else float("nan")
        aud = ((m1["audit"] - m0["audit"]) / (m1["t"] - m0["t"])) if (m0 and m1) else float("nan")
        es, ns = phase_stats(res["existing"], a0, a1), phase_stats(res["new"], a0, a1)
        rows.append({"test": name, "run": run, "phase": ph, "duration_s": round(a1 - a0, 1),
                     "es_n": es["n"], "es_ok": es["ok"], "es_p50_ms": round(es["p50_ms"], 2), "es_p99_ms": round(es["p99_ms"], 2),
                     "es_max_ms": round(es["max_ms"], 2),
                     "ns_n": ns["n"], "ns_ok": ns["ok"], "ns_p50_ms": round(ns["p50_ms"], 1), "ns_max_ms": round(ns["max_ms"], 1),
                     "es_done": done_in(res["existing"], a0, a1), "ns_done": done_in(res["new"], a0, a1),
                     "es_outage_s": round(outage(res["existing"], a0, a1), 2), "ns_outage_s": round(outage(res["new"], a0, a1), 2),
                     "pep_cpu_cores": round(cpu, 3), "pep_rss_mb_max": round(max((s["rss"] for s in win), default=float("nan")), 1),
                     "pep_threads_max": max((s["threads"] for s in win), default=0), "pep_fds_max": max((s["fds"] for s in win), default=0),
                     "audit_kb_per_s": round(aud / 1024, 1), "pep_alive_end": alive, "watchdog_killed": killed,
                     "attack": json.dumps(att) if ph == "attack" else "", **(logstat if ph == "attack" else {})})
        r = rows[-1]
        print(f"  {name:19s} r{run} {ph:8s} existing {r['es_ok']:4d}/{r['es_n']:<4d} p50 {r['es_p50_ms']:8.2f} p99 {r['es_p99_ms']:9.2f} ms"
              f" gap {r['es_outage_s']:5.2f}s | new {r['ns_ok']:2d}/{r['ns_n']:<2d} p50 {r['ns_p50_ms']:8.1f} ms gap {r['ns_outage_s']:5.2f}s"
              f" | pep {r['pep_cpu_cores']:.2f} cores"
              f" {r['pep_rss_mb_max']:7.1f} MB thr {r['pep_threads_max']} fds {r['pep_fds_max']} audit {r['audit_kb_per_s']} KB/s", flush=True)
    print(f"  {name:19s} r{run} attack={att} pep_alive={alive} watchdog={killed} log={logstat}", flush=True)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--tests", default=",".join(TESTS))
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--baseline", type=float, default=10)
    ap.add_argument("--recovery", type=float, default=15)
    ap.add_argument("--pep-cores", default="0-1")
    ap.add_argument("--mock-cores", default="2-5")
    ap.add_argument("--victim-cores", default="6-7")
    ap.add_argument("--client-cores", default="8-31")
    ap.add_argument("--rss-cap-mb", type=float, default=2048)
    ap.add_argument("--label", default="dos")
    ap.add_argument("--out-root", default=str(B.ROOT / "tests/rev1/results"))
    a = ap.parse_args()
    import psutil

    out = Path(a.out_root) / f"{datetime.now().strftime('%Y%m%d-%H%M%S')}_{a.label}"
    out.mkdir(parents=True, exist_ok=False)
    work = Path(tempfile.mkdtemp(prefix="dosbench-"))
    pki, tree = work / "pki", work / "pep"
    subprocess.run(["bash", str(HERE / "make_pki.sh"), str(pki)], check=True, capture_output=True)
    tree.mkdir()
    commit = subprocess.run(["git", "-C", str(B.ROOT / "acl_policy"), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    subprocess.run(f"git -C {B.ROOT / 'acl_policy'} archive HEAD | tar -x -C {tree}", shell=True, check=True)
    rows = []
    mock = B.start_mock(a.python, pki, a.mock_cores, work)
    try:
        for name in a.tests.split(","):
            for run in range(1, a.runs + 1):
                rows += run_one(a, name, run, tree, pki, work, B.cores(a.client_cores), B.cores(a.victim_cores))
                with open(out / "phases.csv", "w", newline="") as f:      # rewritten after every run
                    keys = list(dict.fromkeys(k for r in rows for k in r))
                    w = csv.DictWriter(f, fieldnames=keys)
                    w.writeheader()
                    w.writerows(rows)
    finally:
        B.stop(mock)

    summ = []
    for name in dict.fromkeys(r["test"] for r in rows):
        for ph in ("baseline", "attack", "recovery"):
            rr = [r for r in rows if r["test"] == name and r["phase"] == ph]
            med = lambda k: round(statistics.median([r[k] for r in rr if r[k] == r[k]]), 2) if any(r[k] == r[k] for r in rr) else float("nan")
            summ.append({"test": name, "phase": ph, "runs": len(rr),
                         "es_ok": sum(r["es_ok"] for r in rr), "es_n": sum(r["es_n"] for r in rr),
                         "es_p50_ms": med("es_p50_ms"), "es_p99_ms": med("es_p99_ms"), "es_max_ms": max(r["es_max_ms"] for r in rr),
                         "ns_ok": sum(r["ns_ok"] for r in rr), "ns_n": sum(r["ns_n"] for r in rr), "ns_p50_ms": med("ns_p50_ms"),
                         "es_done": sum(r["es_done"] for r in rr), "ns_done": sum(r["ns_done"] for r in rr),
                         "es_outage_s_max": max(r["es_outage_s"] for r in rr), "ns_outage_s_max": max(r["ns_outage_s"] for r in rr),
                         "pep_cpu_cores": med("pep_cpu_cores"), "pep_rss_mb_max": max(r["pep_rss_mb_max"] for r in rr),
                         "pep_threads_max": max(r["pep_threads_max"] for r in rr), "pep_fds_max": max(r["pep_fds_max"] for r in rr),
                         "audit_kb_per_s": med("audit_kb_per_s"), "pep_alive_all": all(r["pep_alive_end"] for r in rr),
                         "watchdog_killed_any": any(r["watchdog_killed"] for r in rr)})
    with open(out / "summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summ[0]))
        w.writeheader()
        w.writerows(summ)
    cpu = re.search(r"model name\s*:\s*(.*)", Path("/proc/cpuinfo").read_text())
    meta = {"created_utc": datetime.now(timezone.utc).isoformat(), "host": platform.node(), "cpu": cpu.group(1) if cpu else "",
            "python": subprocess.run([a.python, "--version"], capture_output=True, text=True).stdout.strip(),
            "acl_policy_commit": commit, "pep_cores": a.pep_cores, "mock_cores": a.mock_cores, "victim_cores": a.victim_cores,
            "client_cores": a.client_cores, "pep_nofile_soft": NOFILE_SOFT, "rss_cap_mb": a.rss_cap_mb, "runs": a.runs,
            "baseline_s": a.baseline, "recovery_s": a.recovery,
            "tests": {k: {"attacker": v[0].__name__, "processes": v[1], "kwargs": v[2], "attack_s": v[3]} for k, v in TESTS.items()},
            "victim": "existing session: get-config every 20 ms, 10-s timeout; new session: connect+TLS+hello+get-config every 1 s, 10-s deadline",
            "work_dir": str(work)}
    (out / "meta.json").write_text(json.dumps(meta, indent=2))
    print(f"results -> {out}")


if __name__ == "__main__":
    mp.set_start_method("fork")
    main()
