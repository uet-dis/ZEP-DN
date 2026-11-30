#!/usr/bin/env python3
"""
Plot E2E latency and throughput vs. concurrent requests from tests/rev1/perf_e2e.py results.

  python3 tests/rev1/plot_e2e.py --out-dir figs \
      --run unprotected=tests/rev1/results/<ts>_no-secure \
      --run transport=tests/rev1/results/<ts>_openziti-only \
      --run policy=tests/rev1/results/<ts>_sf-only \
      --run full=tests/rev1/results/<ts>_all-secure

Writes NEW files fig_e2e_latency_rev1.pdf / fig_e2e_throughput_rev1.pdf and
fig_e2e_rev1_data.csv with the plotted values. Error bars: 95 % Student-t CI over the runs of each level.
Palette: categorical slots 1-4 of the dataviz reference palette (validated, light mode); every series also
has its own marker and line style, so identity never depends on colour alone.
"""
import argparse
import csv
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FuncFormatter, NullLocator  # noqa: E402

SERIES = [  # key, legend label, colour (slot order), marker, line style
    ("unprotected", "Unprotected", "#2a78d6", "o", "-"),
    ("transport", "Transport Isolation", "#eb6834", "s", "--"),
    ("policy", "Policy Enforcement", "#1baf7a", "^", ":"),
    ("full", "Full Protection", "#eda100", "D", "-."),
]
INK, INK2, GRID = "#1f1f1e", "#5c5b55", "#e4e3df"


def load(run_dirs):
    """run_dirs: comma-separated result directories of one configuration (e.g. separate level groups).
    A concurrency level may appear in only one of them."""
    by_level = {}
    for run_dir in run_dirs.split(","):
        with open(os.path.join(run_dir, "throughput_summary.csv")) as f:
            for r in csv.DictReader(f):
                row = {k: float(r[k]) for k in ("level", "throughput_rps", "throughput_ci95", "lat_mean_ms", "lat_mean_ci95")}
                row["source"] = run_dir
                if row["level"] in by_level:
                    raise SystemExit(f"level {row['level']} appears in {by_level[row['level']]['source']} and {run_dir}")
                by_level[row["level"]] = row
    return [by_level[k] for k in sorted(by_level)]


def style(ax, ylabel, logy=False):
    ax.set_xscale("log")
    ax.xaxis.set_minor_locator(NullLocator())
    ax.set_xlabel("Number of concurrent requests", color=INK)
    ax.set_ylabel(ylabel, color=INK)
    ax.grid(True, which="major", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(INK2)
    ax.tick_params(colors=INK2)
    if logy:
        ax.set_yscale("log")
        ax.yaxis.set_minor_locator(NullLocator())
        ax.set_yticks([10, 100, 1000, 10000])
        ax.set_ylim(20, 45000)
    else:
        ax.set_ylim(bottom=0)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:,.0f}"))


def plot(data, metric, ci, ylabel, path, levels, legend_loc, logy=False):
    fig, ax = plt.subplots(figsize=(3.5, 2.7))  # sized for a half-width subfigure
    for key, label, color, marker, ls in SERIES:
        if key not in data:
            continue
        rows = data[key]
        ax.errorbar([r["level"] for r in rows], [r[metric] for r in rows], yerr=[r[ci] for r in rows],
                    label=label, color=color, marker=marker, linestyle=ls, linewidth=1.4, markersize=5,
                    markerfacecolor="white", markeredgewidth=1.4, capsize=2.5, elinewidth=0.9)
    style(ax, ylabel, logy=logy)
    ticks = [t for t in (1, 10, 100, 1000) if min(levels) <= t <= max(levels)]  # decades, like the original figure
    ax.set_xticks(ticks)
    ax.set_xticklabels([str(t) for t in ticks])
    ax.legend(frameon=False, loc=legend_loc, fontsize=7.5, labelcolor=INK)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
    print("wrote", path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", action="append", required=True, help="key=dir[,dir...] (keys: unprotected, transport, policy, full)")
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args()
    plt.rcParams.update({"font.family": "serif", "font.size": 9, "pdf.fonttype": 42})
    data = {}
    for item in a.run:
        key, d = item.split("=", 1)
        data[key] = load(d)
    levels = sorted({r["level"] for rows in data.values() for r in rows})
    os.makedirs(a.out_dir, exist_ok=True)
    for name in ("fig_e2e_latency_rev1.pdf", "fig_e2e_throughput_rev1.pdf", "fig_e2e_rev1_data.csv"):
        if os.path.exists(os.path.join(a.out_dir, name)):
            print("note: overwriting previous", name)
    plot(data, "lat_mean_ms", "lat_mean_ci95", "Avg latency (ms)", os.path.join(a.out_dir, "fig_e2e_latency_rev1.pdf"), levels, "upper left", logy=True)
    plot(data, "throughput_rps", "throughput_ci95", "Throughput (req/s)", os.path.join(a.out_dir, "fig_e2e_throughput_rev1.pdf"), levels, "lower right")
    with open(os.path.join(a.out_dir, "fig_e2e_rev1_data.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["configuration", "concurrency", "throughput_rps", "throughput_ci95", "lat_mean_ms", "lat_mean_ci95", "source"])
        for key, label, *_ in SERIES:
            for r in data.get(key, []):
                w.writerow([label, int(r["level"]), r["throughput_rps"], r["throughput_ci95"], r["lat_mean_ms"], r["lat_mean_ci95"],
                            r["source"]])


if __name__ == "__main__":
    main()
