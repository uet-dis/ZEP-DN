#!/usr/bin/env python3
"""
Algorithm-1 evaluation: correctness (decision matrix vs an independent oracle) and per-stage cost,
for the baseline PEP (device-RBAC only) and the revised PEP (PEP-side authorization).

  python3 tests/rev1/algorithm/evaluate.py --old-tree baseline/acl_policy-ad6d0a1 --new-tree acl_policy [--iterations 3000]
  python3 tests/rev1/algorithm/evaluate.py [--old REV] [--new REV]             # trees taken from git revisions instead

Writes a NEW directory tests/rev1/algorithm/results/<YYYYmmdd-HHMMSS>[_label]/ (never overwrites).
"""
import argparse
import csv
import json
import os
import platform
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cases as C  # noqa: E402

ACL_REPO = HERE.parents[2] / "acl_policy"


def export_tree(rev, dest):
    data = subprocess.run(["git", "-C", str(ACL_REPO), "archive", "--format=tar", rev],
                          check=True, capture_output=True).stdout
    dest.mkdir(parents=True)
    with tempfile.TemporaryFile() as tf:
        tf.write(data)
        tf.seek(0)
        with tarfile.open(fileobj=tf) as t:
            t.extractall(dest)
    rev_id = subprocess.run(["git", "-C", str(ACL_REPO), "rev-parse", "--short", rev],
                            capture_output=True, text=True).stdout.strip()
    return rev_id


def run_harness(python, tree, mode, out, work, extra=()):
    work.mkdir(parents=True, exist_ok=True)
    subprocess.run([python, str(HERE / "harness.py"), str(tree), mode, str(out), *extra],
                   cwd=work, check=True)
    return json.loads(Path(out).read_text())


def judge(obs, case, role):
    exp = C.expectation(case, role)
    acked = obs["reply"] in ("ok", "data")
    writes = obs["device_writes"]
    if exp["permit"]:
        if acked and writes == exp["writes"]:
            return "correct"
        if writes > exp["writes"]:
            return "false-permit (unauthorized write executed)"
        return "false-deny"
    if writes > 0:
        return "false-permit (unauthorized write executed)"
    if acked:
        return "false-permit (success acknowledged, not executed)"
    return "correct"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", default="ad6d0a1")
    ap.add_argument("--new", default="pep-authz")
    ap.add_argument("--old-tree")
    ap.add_argument("--new-tree")
    ap.add_argument("--python", default=sys.executable, help="interpreter with lxml (e.g. the PEP venv)")
    ap.add_argument("--iterations", default="3000")
    ap.add_argument("--label", default="")
    ap.add_argument("--out-root", default=str(HERE / "results"))
    a = ap.parse_args()

    out = Path(a.out_root) / (datetime.now().strftime("%Y%m%d-%H%M%S") + (f"_{a.label}" if a.label else ""))
    out.mkdir(parents=True, exist_ok=False)
    scratch = Path(tempfile.mkdtemp(prefix="alg1-eval-"))
    trees = {}
    for name, rev, tree in (("baseline", a.old, a.old_tree), ("revised", a.new, a.new_tree)):
        if tree:
            trees[name] = (Path(tree).resolve(), Path(tree).name)
        else:
            trees[name] = (scratch / name, export_tree(rev, scratch / name))

    res = {}
    for name, (tree, rev) in trees.items():
        print(f"[{name}] {rev}: cases ...")
        res[name] = run_harness(a.python, tree, "cases", scratch / f"{name}-cases.json", scratch / f"{name}-work")
        print(f"[{name}] {rev}: stage benchmark ({a.iterations} iterations) ...")
        res[name]["bench"] = run_harness(a.python, tree, "bench", scratch / f"{name}-bench.json",
                                         scratch / f"{name}-work-bench", (a.iterations,))

    # ---- correctness: per case x role
    rows, summary = [], {n: {} for n in trees}
    index = {c[0]: c for c in C.CASES}
    for i, obs_base in enumerate(res["baseline"]["cases"]):
        obs_new = res["revised"]["cases"][i]
        case = index[obs_base["id"]]
        exp = C.expectation(case, obs_base["role"])
        row = {"id": case[0], "group": case[1], "case": case[2], "role": obs_base["role"],
               "expected": ("permit" if exp["permit"] else "deny") + (f", {exp['writes']} write" if exp["writes"] else "")}
        for name, obs in (("baseline", obs_base), ("revised", obs_new)):
            verdict = judge(obs, case, obs["role"])
            row[f"{name}_reply"] = obs["reply"] + (f" ({obs['error_tag']})" if obs["error_tag"] else "")
            row[f"{name}_device_attempts"] = obs["device_attempts"]
            row[f"{name}_device_writes"] = obs["device_writes"]
            row[f"{name}_verdict"] = verdict
            s = summary[name]
            s["cases"] = s.get("cases", 0) + 1
            s[verdict] = s.get(verdict, 0) + 1
            exp_deny_write = (not exp["permit"]) and obs["device_attempts"] > 0
            s["unauthorized requests reaching the device"] = s.get("unauthorized requests reaching the device", 0) + int(exp_deny_write)
            if obs["crash"]:
                s["crashes"] = s.get("crashes", 0) + 1
        rows.append(row)
    with open(out / "decision_matrix.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    # ---- identity phase
    id_rows = []
    for i, (cid, desc, _, expected) in enumerate(C.IDENTITY_CASES):
        r = {"id": cid, "case": desc, "expected_role": expected or "no access"}
        for name in trees:
            got = res[name]["identity"][i]["role"]
            r[f"{name}_role"] = got or "no access"
            ok = got == expected
            r[f"{name}_verdict"] = "correct" if ok else ("false-permit" if got else "false-deny")
            summary[name][f"identity {r[f'{name}_verdict']}"] = summary[name].get(f"identity {r[f'{name}_verdict']}", 0) + 1
        id_rows.append(r)
    with open(out / "identity_phase.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(id_rows[0]))
        w.writeheader()
        w.writerows(id_rows)

    # ---- per-stage cost
    st_rows = []
    for name in trees:
        for key, v in res[name]["bench"].items():
            stage, rpc = key.split("|")
            st_rows.append({"version": name, "stage": stage, "rpc": rpc, **{k: round(x, 2) for k, x in v.items()}})
    with open(out / "stage_cost.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(st_rows[0]))
        w.writeheader()
        w.writerows(st_rows)

    with open(out / "summary.csv", "w", newline="") as f:
        keys = sorted({k for s in summary.values() for k in s})
        w = csv.writer(f)
        w.writerow(["metric"] + list(trees))
        for k in keys:
            w.writerow([k] + [summary[n].get(k, 0) for n in trees])

    cpu = ""
    try:
        cpu = next(l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name"))
    except Exception:
        pass
    lxml_v = subprocess.run([a.python, "-c", "import lxml.etree as e; print(e.__version__)"], capture_output=True, text=True).stdout.strip()
    meta = {"created_utc": datetime.now(timezone.utc).isoformat(), "host": platform.node(), "cpu": cpu,
            "python": subprocess.run([a.python, "-V"], capture_output=True, text=True).stdout.strip(), "lxml": lxml_v,
            "baseline": trees["baseline"][1], "revised": trees["revised"][1], "iterations": a.iterations,
            "cases": len(C.CASES), "roles": list(C.ROLES), "identity_cases": len(C.IDENTITY_CASES),
            "device_model": "fake gNMI: reads allowed, writes only with admin credential (SONiC GNMI_CLIENT_CERT roles)"}
    (out / "meta.json").write_text(json.dumps(meta, indent=2))
    (out / "raw.json").write_text(json.dumps(res, indent=1))

    print(f"\nresults -> {out}")
    for k in sorted({k for s in summary.values() for k in s}):
        print(f"  {k:52s} " + "  ".join(f"{n}={summary[n].get(k, 0):<4}" for n in trees))


if __name__ == "__main__":
    main()
