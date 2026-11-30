# Results reported in the paper

Each directory holds the files written by one run of the script in the last column (`meta.json`: run parameters,
host, start time). Directories are renamed from the scripts' `<timestamp>_<label>` output; file names are unchanged.

## Security

| Directory | Paper | Script |
|---|---|---|
| `security/systematic-tests/` | Table 3: decision matrix, identity phase, summary | `tests/rev1/algorithm/evaluate.py` |
| `security/live-check/` | Section 4.3.1: live check (20 cases) and audit-chain verification | `tests/rev1/algorithm/live_spotcheck.py` |
| `security/cross-segment/` | Scenario C: cross-segment access through the overlay | — |
| `security/dos-pep/` | Section 4.3.3: denial-of-service tests on the PEP in isolation | `tests/rev1/mockbench/dos.py` |
| `security/dos-overlay-k1/`, `security/dos-overlay-k20/` | Section 4.3.3: silent connections through the overlay (K = 1, 20) | `tests/rev1/mockbench/dos_overlay_check.sh` |

## Performance

| Directory | Paper | Script |
|---|---|---|
| `security/systematic-tests/stage_cost.csv` | Section 4.4.2: authorization and YANG-validation cost (25 / 122 µs, 2.3 ms) | `tests/rev1/algorithm/evaluate.py` |
| `performance/pep-capacity/` | Section 4.4.2: isolated PEP capacity | `tests/rev1/mockbench/bench.py` |
| `performance/e2e/<configuration>/` | Section 4.4.1: Table 4 and Fig. 6 | `tests/rev1/perf_e2e.py` |

`<configuration>` is `unprotected`, `transport-isolation` (OpenZiti only), `policy-enforcement` (PEP only) or
`full-protection` (both). Each has four runs by concurrency level c:

| Run | Contents |
|---|---|
| `c1-200/` | sequential latency (`latency_*.csv`), bandwidth (`bandwidth_runs.csv`) and throughput at c = 1, 10, 50, 100, 200 |
| `c5-20/` | throughput at c = 5, 20 |
| `c500/` | throughput at c = 500 |
| `c1000/` | throughput at c = 1000 |

`summary.json` also holds the idle resource usage before each run. Raw resource-monitor samples are not included;
their aggregates are the `pep_*` and `router_*` columns of the summary files.

Fig. 6 from these runs:
```
runs() { d=results/performance/e2e/$1; echo $d/c1-200,$d/c5-20,$d/c500,$d/c1000; }
python3 tests/rev1/plot_e2e.py --out-dir figs \
  --run unprotected=$(runs unprotected) --run transport=$(runs transport-isolation) \
  --run policy=$(runs policy-enforcement) --run full=$(runs full-protection)
```

## Notes

- `baseline`, `revised`, `acl_policy_commit` and `git_commit` in `meta.json` are commits of the development
  repository: `ad6d0a1` is `baseline/acl_policy-ad6d0a1/` and `b314ab2` is `acl_policy/` of this repository.
- `deployed` in `security/live-check/meta.json` is the MD5 prefix of `sam/authz.py` and `sam/session_context.py` on
  the PEP host and matches `acl_policy/`.
- Testbed hosts are replaced by `PEP_HOST`, `ROUTER_HOST`, `SDNC_HOST` and `SONIC_HOST`.
