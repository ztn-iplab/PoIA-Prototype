#!/usr/bin/env python3
"""Local P-256 verification under concurrency, the matrix behind the throughput figure.

For each worker count and repetition, runs scripts/measure_performance_scalability.py
with 30,000 operations in total, split evenly across workers, and writes the summary to
<out-dir>/load<N>_rep<R>/. scripts/make_throughput_figure.py reads that layout.
"""
import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
parser.add_argument("--loads", default="1,10,80,120,200")
parser.add_argument("--total-ops", type=int, default=30000)
parser.add_argument("--repeats", type=int, default=3)
parser.add_argument("--out-dir", required=True)
args = parser.parse_args()
for load in [int(v) for v in args.loads.split(",")]:
    for rep in range(1, args.repeats + 1):
        out = Path(args.out_dir) / f"load{load}_rep{rep}"
        out.mkdir(parents=True, exist_ok=True)
        subprocess.run([sys.executable, str(ROOT / "scripts" / "measure_performance_scalability.py"),
                        "--loads", str(load), "--ops-per-user", str(args.total_ops // load),
                        "--out-dir", str(out)], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
        print(f"load {load} rep {rep} done", flush=True)
