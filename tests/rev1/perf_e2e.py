#!/usr/bin/env python3
"""
ZEP-DN end-to-end performance test.

Every run writes into a NEW directory  tests/rev1/results/<YYYYmmdd-HHMMSS>_<label>/
and refuses to start if that directory already exists.

Flow: client --REST--> SDN-C :30267 --NETCONF--> [OpenZiti] --> Secure Framework --gNMI--> SONiC

Method
  * throughput: closed loop with a constant number of workers (no batch barrier);
    throughput = OK completions inside the measurement window / window length (wall clock)
  * failed and timed-out requests are recorded and reported, never dropped from the statistics
  * repeated runs per level -> mean and 95 % CI (Student t), plus p50/p95/p99 latency
  * raw per-request data saved (CSV / CSV.gz) for re-analysis
  * CPU and RSS of the ziti router *process* (worker1) and of the PEP process (zepdn-sf on $PEP_HOST),
    in addition to whole-host CPU

Credentials: SDNC_* and ROUTER_* from tests/.env; PEP host password from env PASS_SERVER.
Nothing secret is written to the result files.
"""
import argparse
import base64
import csv
import gzip
import json
import math
import os
import re
import shlex
import socket
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
TESTS = HERE.parent
ROOT = TESTS.parent


# ----------------------------------------------------------------------------- env
def load_env(path: Path):
    try:
        from dotenv import load_dotenv
        load_dotenv(path)
        return
    except ImportError:
        pass
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


# ----------------------------------------------------------------------------- stats
_T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306,
        9: 2.262, 10: 2.228, 12: 2.179, 15: 2.131, 20: 2.086, 25: 2.060, 30: 2.042}


def t95(df):
    if df <= 0:
        return float("nan")
    if df > 30:
        return 1.96
    return _T95[max(k for k in _T95 if k <= df)]  # nearest lower df -> conservative


def mean_ci(values):
    vals = [v for v in values if v is not None and not math.isnan(v)]
    if not vals:
        return float("nan"), float("nan")
    m = statistics.mean(vals)
    if len(vals) < 2:
        return m, float("nan")
    return m, t95(len(vals) - 1) * statistics.stdev(vals) / math.sqrt(len(vals))


def pct(sorted_vals, p):
    if not sorted_vals:
        return float("nan")
    k = (len(sorted_vals) - 1) * p / 100.0
    lo, hi = math.floor(k), math.ceil(k)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def r(x, nd=3):
    return None if x is None or (isinstance(x, float) and math.isnan(x)) else round(x, nd)


# ----------------------------------------------------------------------------- HTTP target
class Target:
    """GET of the demo ACL container through SDN-C."""

    def __init__(self, host, port, user, password, node, timeout):
        self.url = (f"http://{host}:{port}/rests/data/network-topology:network-topology/"
                    f"topology=topology-netconf/node={node}/yang-ext:mount/openconfig-acl:acl/acl-sets")
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {"Accept": "application/json", "Authorization": f"Basic {token}"}
        self.timeout = timeout

    def get(self):
        t0 = time.perf_counter()
        code, err = 0, ""
        try:
            req = urllib.request.Request(self.url, headers=self.headers)
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # new TCP conn per request
                resp.read()
                code = resp.status
        except urllib.error.HTTPError as e:
            code, err = e.code, "http"
        except socket.timeout:
            err = "timeout"
        except urllib.error.URLError as e:
            err = "timeout" if isinstance(e.reason, socket.timeout) else f"conn:{type(e.reason).__name__}"
        except Exception as e:  # noqa: BLE001 - record any client-side failure
            err = type(e).__name__
        return (time.perf_counter() - t0) * 1000.0, code == 200, code, err


# ----------------------------------------------------------------------------- remote sampler
class RemoteSampler(threading.Thread):
    """Samples host CPU/memory and one process (CPU ticks, RSS) over SSH every `interval` s."""

    def __init__(self, name, host, user, password, pattern, interval=1.0):
        super().__init__(daemon=True)
        self.label, self.host, self.user, self.password = name, host, user, password
        self.pattern, self.interval = pattern, interval
        self.samples, self.stop_evt = [], threading.Event()
        self.ssh, self.pid, self.cmdline, self.clk, self.ncpu, self.error = None, None, None, 100, 1, None

    def _run(self, cmd):
        _, out, _ = self.ssh.exec_command(cmd, timeout=10)
        return out.read().decode(errors="replace")

    def open(self):
        import paramiko
        self.ssh = paramiko.SSHClient()
        self.ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.ssh.connect(self.host, username=self.user, password=self.password, timeout=10,
                         allow_agent=False, look_for_keys=False)
        self.clk = int(self._run("getconf CLK_TCK").strip() or 100)
        self.ncpu = int(self._run("nproc").strip() or 1)
        pid = (self._run(f"pgrep -o -f {shlex.quote(self.pattern)}").split() or [None])[0]
        if pid:
            cmd = self._run(f"tr '\\0' ' ' < /proc/{pid}/cmdline").strip()
            if self.pattern in cmd:
                self.pid, self.cmdline = pid, cmd[:200]
        self.start()
        return self

    def run(self):
        cmd = "head -1 /proc/stat; grep -E '^(MemTotal|MemAvailable):' /proc/meminfo"
        if self.pid:
            cmd += f"; cat /proc/{self.pid}/stat 2>/dev/null; grep VmRSS /proc/{self.pid}/status 2>/dev/null"
        while not self.stop_evt.is_set():
            ts = time.time()
            try:
                lines = self._run(cmd).splitlines()
                cpu = [int(x) for x in lines[0].split()[1:]]
                total, idle = sum(cpu[:8]), cpu[3] + cpu[4]
                mem = {ln.split(":")[0]: int(ln.split()[1]) for ln in lines[1:3]}
                ticks = rss = None
                if self.pid and len(lines) >= 5:
                    rest = lines[3][lines[3].rfind(")") + 2:].split()  # rest[0] = field 3 (state)
                    ticks = int(rest[11]) + int(rest[12])              # utime + stime (fields 14, 15)
                    rss = int(lines[4].split()[1])                     # kB
                self.samples.append((ts, total, idle, mem.get("MemTotal"), mem.get("MemAvailable"), ticks, rss))
            except Exception as e:  # noqa: BLE001
                self.error = str(e)[:200]
            self.stop_evt.wait(self.interval)

    def close(self):
        self.stop_evt.set()
        self.join(timeout=5)
        if self.ssh:
            self.ssh.close()

    def window(self, t0, t1):
        s = [x for x in self.samples if t0 <= x[0] <= t1]
        if len(s) < 2:
            return {}
        a, b = s[0], s[-1]
        dt, dtot, didle = b[0] - a[0], b[1] - a[1], b[2] - a[2]
        out = {}
        if dtot > 0:
            out["host_cpu_pct"] = 100.0 * (1 - didle / dtot)
            out["host_cpu_m"] = out["host_cpu_pct"] / 100.0 * self.ncpu * 1000
        used = [(x[3] - x[4]) / 1024 for x in s if x[3] and x[4]]
        if used:
            out["host_mem_used_mb"] = statistics.mean(used)
        if a[5] is not None and b[5] is not None and dt > 0:
            out["proc_cpu_m"] = (b[5] - a[5]) / self.clk / dt * 1000   # millicores of the process
            rss = [x[6] / 1024 for x in s if x[6]]
            if rss:
                out["proc_rss_mb"] = statistics.mean(rss)
                out["proc_rss_mb_max"] = max(rss)
        return out

    def dump(self, path):
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["ts_unix", "cpu_total_ticks", "cpu_idle_ticks", "mem_total_kb", "mem_avail_kb",
                        "proc_ticks", "proc_rss_kb"])
            w.writerows(self.samples)


def monitor_cols(monitors, t0, t1):
    row = {}
    for m in monitors:
        for k, v in m.window(t0, t1).items():
            row[f"{m.label}_{k}"] = v
    return row


# ----------------------------------------------------------------------------- tests
def latency_test(target, args, out, monitors):
    print(f"[latency] {args.runs} runs x {args.samples} sequential GETs (warm-up {args.warmup})")
    raw_path = out / "latency_raw.csv"
    run_means, all_ok, counts = [], [], {"ok": 0, "http": 0, "timeout": 0, "other": 0}
    t_start = time.time()
    with open(raw_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["run", "sample", "start_unix", "latency_ms", "ok", "http_code", "error"])
        for run in range(1, args.runs + 1):
            for _ in range(args.warmup):
                target.get()
            ok_lat = []
            for i in range(args.samples):
                ts = time.time()
                ms, ok, code, err = target.get()
                w.writerow([run, i, f"{ts:.6f}", f"{ms:.3f}", int(ok), code, err])
                if ok:
                    ok_lat.append(ms)
                    counts["ok"] += 1
                else:
                    counts["http" if err == "http" else "timeout" if err == "timeout" else "other"] += 1
            if ok_lat:
                run_means.append(statistics.mean(ok_lat))
                all_ok.extend(ok_lat)
            print(f"  run {run}: mean={statistics.mean(ok_lat) if ok_lat else float('nan'):.2f} ms "
                  f"ok={len(ok_lat)}/{args.samples}")
    t_end = time.time()
    s = sorted(all_ok)
    m, ci = mean_ci(run_means)
    total = sum(counts.values())
    row = {"runs": args.runs, "samples_per_run": args.samples, "requests": total, "ok": counts["ok"],
           "http_errors": counts["http"], "timeouts": counts["timeout"], "other_errors": counts["other"],
           "error_rate": r((total - counts["ok"]) / total if total else float("nan"), 4),
           "mean_of_run_means_ms": r(m), "ci95_ms": r(ci), "p50_ms": r(pct(s, 50)), "p95_ms": r(pct(s, 95)),
           "p99_ms": r(pct(s, 99)), "min_ms": r(s[0] if s else None), "max_ms": r(s[-1] if s else None)}
    row.update({k: r(v) for k, v in monitor_cols(monitors, t_start, t_end).items()})
    write_rows(out / "latency_summary.csv", [row])
    return row


def throughput_run(target, conc, args):
    state = {"t0": 0.0, "t_end": 0.0}
    records, lock = [], threading.Lock()
    barrier = threading.Barrier(conc + 1)

    def worker(wid):
        local, seq = [], 0
        barrier.wait()
        while time.perf_counter() < state["t_end"]:
            s = time.perf_counter()
            ms, ok, code, err = target.get()
            local.append((wid, seq, s - state["t0"], ms, ok, code, err))
            seq += 1
        with lock:
            records.extend(local)

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(conc)]
    for t in threads:
        t.start()
    state["t0"] = time.perf_counter()
    state["t_end"] = state["t0"] + args.ramp + args.duration
    wall0 = time.time()
    barrier.wait()
    for t in threads:
        t.join(timeout=args.ramp + args.duration + args.timeout + 30)
    return records, wall0 + args.ramp, wall0 + args.ramp + args.duration


def throughput_test(target, args, out, monitors):
    print(f"[throughput] levels={args.levels} runs={args.tp_runs} window={args.duration}s ramp={args.ramp}s")
    win0, win1 = args.ramp, args.ramp + args.duration
    rows = []
    with gzip.open(out / "throughput_raw.csv.gz", "wt", newline="") as fz:
        w = csv.writer(fz)
        w.writerow(["level", "run", "worker", "seq", "start_rel_s", "latency_ms", "ok", "http_code", "error"])
        for conc in args.levels:
            per_run_tp, per_run_mean, lat_ok, mon_rows = [], [], [], []
            c = {"started": 0, "ok": 0, "http": 0, "timeout": 0, "other": 0, "late": 0}
            for run in range(1, args.tp_runs + 1):
                recs, mw0, mw1 = throughput_run(target, conc, args)
                ok_in_window, run_lat = 0, []
                for (wid, seq, st, ms, ok, code, err) in recs:
                    w.writerow([conc, run, wid, seq, f"{st:.6f}", f"{ms:.3f}", int(ok), code, err])
                    end = st + ms / 1000.0
                    if win0 <= st < win1:                      # requests started inside the window
                        c["started"] += 1
                        if ok:
                            c["ok"] += 1
                            run_lat.append(ms)
                        else:
                            c["http" if err == "http" else "timeout" if err == "timeout" else "other"] += 1
                        if end > win1:
                            c["late"] += 1
                    if ok and win0 < end <= win1:              # completions inside the window
                        ok_in_window += 1
                tp = ok_in_window / args.duration
                per_run_tp.append(tp)
                if run_lat:
                    per_run_mean.append(statistics.mean(run_lat))
                    lat_ok.extend(run_lat)
                mon_rows.append(monitor_cols(monitors, mw0, mw1))
                print(f"  c={conc:<5} run {run}: {tp:8.1f} req/s  mean={statistics.mean(run_lat) if run_lat else float('nan'):8.1f} ms "
                      f"started={len(recs)}")
                time.sleep(args.cooldown)
            s = sorted(lat_ok)
            tp_m, tp_ci = mean_ci(per_run_tp)
            lm, lci = mean_ci(per_run_mean)
            row = {"level": conc, "runs": args.tp_runs, "throughput_rps": r(tp_m), "throughput_ci95": r(tp_ci),
                   "lat_mean_ms": r(lm), "lat_mean_ci95": r(lci), "lat_p50_ms": r(pct(s, 50)),
                   "lat_p95_ms": r(pct(s, 95)), "lat_p99_ms": r(pct(s, 99)), "requests_started": c["started"],
                   "ok": c["ok"], "http_errors": c["http"], "timeouts": c["timeout"], "other_errors": c["other"],
                   "error_rate": r((c["started"] - c["ok"]) / c["started"] if c["started"] else float("nan"), 4),
                   "late_completions": c["late"],
                   "littles_law_rps": r(conc / (lm / 1000.0) if lm and not math.isnan(lm) else None)}
            keys = sorted({k for m in mon_rows for k in m})
            row.update({k: r(statistics.mean([m[k] for m in mon_rows if k in m])) for k in keys})
            rows.append(row)
            write_rows(out / "throughput_summary.csv", rows)   # rewrite after every level (crash-safe)
    return rows


def bandwidth_test(args, out, monitors):
    print(f"[bandwidth] iperf3 -c {args.iperf_target} -t {args.bw_seconds} x {args.bw_runs}")
    runs = []
    for i in range(1, args.bw_runs + 1):
        t0 = time.time()
        p = subprocess.run(["iperf3", "-c", args.iperf_target, "-t", str(args.bw_seconds), "-J"],
                           capture_output=True, text=True)
        t1 = time.time()
        rec = {"run": i}
        try:
            d = json.loads(p.stdout)
            if "error" in d:
                rec["error"] = d["error"]
            else:
                rec.update({"sent_mbps": d["end"]["sum_sent"]["bits_per_second"] / 1e6,
                            "received_mbps": d["end"]["sum_received"]["bits_per_second"] / 1e6,
                            "retransmits": d["end"]["sum_sent"].get("retransmits", 0)})
        except Exception as e:  # noqa: BLE001
            rec["error"] = f"iperf3 output not parseable: {e}"
        rec.update(monitor_cols(monitors, t0 + 1, t1 - 1))
        runs.append(rec)
        print(f"  run {i}: {rec.get('received_mbps', float('nan')):.1f} Mbps {rec.get('error', '')}")
        time.sleep(args.cooldown)
    write_rows(out / "bandwidth_runs.csv", [{k: r(v) if isinstance(v, float) else v for k, v in x.items()} for x in runs])
    m, ci = mean_ci([x.get("received_mbps") for x in runs if "received_mbps" in x])
    return {"runs": len(runs), "received_mbps_mean": r(m), "received_mbps_ci95": r(ci)}


# ----------------------------------------------------------------------------- helpers
def write_rows(path, rows):
    keys = []
    for row in rows:
        keys += [k for k in row if k not in keys]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


def git_commit():
    try:
        return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True, timeout=5).stdout.strip() or None
    except Exception:  # noqa: BLE001
        return None


def parse_args():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--label", required=True, help="configuration name, e.g. all-secure | openziti-only | sf-only | no-secure")
    p.add_argument("--node", required=True, help="SDN-C NETCONF node, e.g. sonic-internal | sonic-internal-without-openziti")
    p.add_argument("--iperf-target", help="sonic.internal (via OpenZiti) or the PEP host address (direct); required unless bandwidth is skipped")
    p.add_argument("--sdnc-host", default=None, help="default: SDNC_HOST from tests/.env")
    p.add_argument("--skip", default="", help="comma list of: latency,throughput,bandwidth")
    p.add_argument("--runs", type=int, default=10, help="latency runs")
    p.add_argument("--samples", type=int, default=100, help="latency samples per run")
    p.add_argument("--warmup", type=int, default=10, help="latency warm-up requests per run")
    p.add_argument("--levels", default="1,5,10,20,50,100,200,500,1000")
    p.add_argument("--tp-runs", type=int, default=5, help="runs per concurrency level")
    p.add_argument("--duration", type=float, default=30, help="throughput measurement window (s)")
    p.add_argument("--ramp", type=float, default=3, help="throughput ramp-up excluded from the window (s)")
    p.add_argument("--cooldown", type=float, default=5)
    p.add_argument("--timeout", type=float, default=10, help="HTTP timeout (s)")
    p.add_argument("--bw-runs", type=int, default=3)
    p.add_argument("--bw-seconds", type=int, default=10)
    p.add_argument("--baseline", type=float, default=10, help="idle monitoring before tests (s)")
    p.add_argument("--monitor", default="router,pep", help="comma list of: router,pep (empty = none)")
    p.add_argument("--out-root", default=str(HERE / "results"))
    a = p.parse_args()
    a.levels = [int(x) for x in a.levels.split(",") if x]
    a.skip = {x.strip() for x in a.skip.split(",") if x.strip()}
    a.monitor = {x.strip() for x in a.monitor.split(",") if x.strip()}
    if "bandwidth" not in a.skip and not a.iperf_target:
        p.error("--iperf-target is required unless --skip bandwidth")
    return a


def main():
    args = parse_args()
    load_env(TESTS / ".env")
    host = args.sdnc_host or os.getenv("SDNC_HOST", "localhost")
    port = int(os.getenv("SDNC_PORT", "30267"))
    user, password = os.getenv("SDNC_USER"), os.getenv("SDNC_PASS")
    if not (user and password):
        sys.exit("SDNC_USER/SDNC_PASS missing (tests/.env)")

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = Path(args.out_root) / f"{stamp}_{re.sub(r'[^A-Za-z0-9._-]', '_', args.label)}"
    out.mkdir(parents=True, exist_ok=False)          # never overwrite an earlier run
    print(f"results -> {out}")

    monitors, meta_mon = [], {}
    specs = {"router": (os.getenv("ROUTER_HOST"), os.getenv("ROUTER_USER"), os.getenv("ROUTER_PASS"), "ziti router run"),
             "pep": (os.getenv("PEP_HOST"), "dis", os.getenv("PASS_SERVER"), "app.py --port 6513")}
    for name in sorted(args.monitor):
        h, u, pw, pattern = specs[name]
        if not (h and u and pw):
            print(f"  monitor {name}: skipped (missing host/credentials)")
            continue
        try:
            m = RemoteSampler(name, h, u, pw, pattern).open()
            monitors.append(m)
            meta_mon[name] = {"host": h, "process": m.cmdline, "pid": m.pid, "ncpu": m.ncpu}
            if not m.pid:
                print(f"  monitor {name}: process '{pattern}' not found, host metrics only")
        except Exception as e:  # noqa: BLE001
            print(f"  monitor {name}: failed ({type(e).__name__})")

    sf_mode = None
    pep = next((m for m in monitors if m.label == "pep"), None)
    if pep:
        sf_mode = {"zepdn_sf": pep._run("systemctl is-active zepdn-sf").strip(),
                   "security_bypass_line": pep._run("grep -E '^[[:space:]]*SECURITY_BYPASS=' /etc/default/zepdn-sf || echo none").strip()}

    meta = {"label": args.label, "node": args.node, "sdnc": f"{host}:{port}", "iperf_target": args.iperf_target,
            "client_host": socket.gethostname(), "git_commit": git_commit(), "sf_mode": sf_mode,
            "monitors": meta_mon, "args": {k: (sorted(v) if isinstance(v, set) else v) for k, v in vars(args).items()},
            "started_utc": datetime.now(timezone.utc).isoformat(), "status": "running"}
    (out / "meta.json").write_text(json.dumps(meta, indent=2))

    target = Target(host, port, user, password, args.node, args.timeout)
    summary = {}
    try:
        if monitors and args.baseline > 0:
            print(f"[baseline] {args.baseline:.0f}s idle")
            b0 = time.time()
            time.sleep(args.baseline)
            summary["baseline"] = {k: r(v) for k, v in monitor_cols(monitors, b0, time.time()).items()}
        if "latency" not in args.skip:
            summary["latency"] = latency_test(target, args, out, monitors)
        if "throughput" not in args.skip:
            summary["throughput"] = throughput_test(target, args, out, monitors)
        if "bandwidth" not in args.skip:
            summary["bandwidth"] = bandwidth_test(args, out, monitors)
        meta["status"] = "completed"
    except KeyboardInterrupt:
        meta["status"] = "interrupted"
    finally:
        for m in monitors:
            m.close()
            m.dump(out / f"monitor_{m.label}_raw.csv")
            if m.error:
                meta["monitors"][m.label]["last_error"] = m.error
        meta["finished_utc"] = datetime.now(timezone.utc).isoformat()
        (out / "meta.json").write_text(json.dumps(meta, indent=2))
        (out / "summary.json").write_text(json.dumps(summary, indent=2))
        print(f"done ({meta['status']}) -> {out}")


if __name__ == "__main__":
    main()
