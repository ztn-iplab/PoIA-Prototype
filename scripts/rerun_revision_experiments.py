#!/usr/bin/env python3
"""Rerun every experiment the journal article reports, in one environment, at one commit.

Each step runs in sequence (timing-sensitive steps share no CPU with another
step), writes its log to experiments/revision_20261130/logs/, and its exit
status, duration and command to experiments/revision_20261130/manifest.json.
Results of the core experiments go under experiments/revision_20261130/; the
root-isolation, confirmation-baseline, end-to-end, extension, encoding and
formal-statistics experiments write to their own folders, as committed.

Run from the repository root on Linux, as root (the root-isolation step creates
OS users; run scripts/setup_isolation_harness.sh once first):

    python scripts/rerun_revision_experiments.py

``--only`` runs named steps; ``--list`` shows them.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = Path("experiments/revision_20261130")
RUN = "revision-20261130"
PY = sys.executable


def steps():
    test_env = {"POIA_TEST_MODE": "true", "POIA_SESSION_SECRET": secrets.token_hex(32)}
    o = str(OUT)
    return [
        # name, command, extra environment, exit status that counts as success
        ("tests", [PY, "-m", "pytest", "-q", "-p", "no:cacheprovider"], {}, 0),
        ("canonicalization_fuzz", [PY, "scripts/run_canonicalization_fuzz.py", "--examples", "5000"], {}, 0),
        ("e1_exact_binding", [PY, "scripts/run_manuscript_e1.py", "--trials", "200", "--run-id", f"e1-{RUN}"], {}, 0),
        ("e2_e4_misuse_robustness", [PY, "scripts/run_manuscript_rq2.py", "--trials", "200", "--run-id", f"rq2-{RUN}"],
         {}, 0),
        ("e3_cross_domain", [PY, "scripts/run_manuscript_rq3.py", "--trials", "200", "--run-id", f"rq3-{RUN}"], {}, 0),
        ("functional_correctness", [PY, "scripts/measure_functional_correctness.py", "--trials", "200",
                                    "--out-dir", f"{o}/functional_correctness"], {}, 0),
        ("control_attack_always_accept", [PY, "scripts/_attack_harness_mutation_wrapper.py"],
         {"POIA_HARNESS_MUTATION": "always_accept"}, "nonzero"),
        ("control_attack_always_reject", [PY, "scripts/_attack_harness_mutation_wrapper.py"],
         {"POIA_HARNESS_MUTATION": "always_reject"}, "nonzero"),
        ("control_fc_no_normalization", [PY, "scripts/_functional_correctness_mutation_wrapper.py"],
         {"POIA_FC_MUTATION": "no_normalization"}, "nonzero"),
        ("original_request_binding", [PY, "scripts/run_original_request_binding_experiment.py", "--run-id", RUN,
                                      "--out-dir", f"{o}/original_request_binding"], {}, 0),
        ("e6_lifecycle_gates", [PY, "scripts/run_lifecycle_resilience_harness.py", "--out-dir",
                                f"{o}/lifecycle_resilience"], {"PYTHONPATH": str(ROOT)}, 0),
        ("e6b_independent_root", [PY, "scripts/run_independent_root_harness.py", "--out-dir",
                                  f"{o}/independent_root"], {}, 0),
        ("e8_auditability", [PY, "scripts/run_auditability_experiment.py", "--run-id", RUN, "--events", "200",
                             "--out-dir", f"{o}/auditability"], {}, 0),
        ("schema_representation", [PY, "scripts/run_usability_structured_analysis.py", "--run-id", RUN,
                                   "--out-dir", f"{o}/usability_structured"], {}, 0),
        ("e5_oauth_api", [PY, "scripts/run_oauth_api_integration.py", "--run-id", RUN, "--trials", "200",
                          "--out-dir", f"{o}/oauth_api_integration"], test_env, 0),
        ("e5_topologies", [PY, "scripts/run_track_c_distributed.py", "--run-id", RUN, "--out-dir",
                           f"{o}/track_c"], {}, 0),
        ("e7_component_costs", [PY, "scripts/run_sensitivity_analysis.py", "--run-id", RUN, "--out-dir",
                                f"{o}/sensitivity_analysis"], {}, 0),
        ("e7_verifier_throughput", [PY, "scripts/run_verifier_scalability_summary.py", "--run-id", RUN,
                                    "--out-dir", f"{o}/verifier_scalability"], {}, 0),
        # Every completed live approval; the released log is analysed, not re-collected.
        ("e7_throughput_matrix", [PY, "scripts/run_throughput_matrix.py", "--out-dir", f"{o}/p256_matrix"], {}, 0),
        ("e7_throughput_figure", [PY, "scripts/make_throughput_figure.py", "--matrix-dir", f"{o}/p256_matrix",
                                  "--out", f"{o}/verification_throughput.pdf"], {}, 0),
        ("e7_live_approval_reanalysis", [PY, "scripts/analyze_live_approval_timing.py", "--poia-csv",
                                         "experiments/live_approval_20260910/poia_experiments_live.csv",
                                         "--out-dir", f"{o}/live_approval", "--no-figure"], {}, 0),
        # Root isolation, confirmation baseline, end to end, extension and formal statistics,
        # rerun at the same commit.
        ("root_isolation", [PY, "scripts/run_root_isolation_harness.py"], {}, 0),
        ("confirmation_baseline", [PY, "scripts/run_confirmation_baseline.py"], {}, 0),
        ("e2e_lifecycle", [PY, "scripts/run_e2e_lifecycle.py"], {}, 0),
        ("malicious_extension", [PY, "scripts/run_malicious_extension.py"], {}, 0),
        ("formal_statistics", [PY, "scripts/run_formal_statistics.py"], {}, 0),
    ]


def environment():
    def run(*cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT).stdout.strip()
        except OSError:
            return ""
    cpu = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")), platform.processor())
    return {"commit": run("git", "rev-parse", "HEAD"),
            "working_tree_clean": not run("git", "status", "--porcelain", "--", "app", "scripts", "formal-models"),
            "python": sys.version.split()[0], "platform": platform.platform(), "machine": platform.machine(),
            "cpu": cpu, "cpus": os.cpu_count(),
            "memory_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1),
            "tamarin": run("tamarin-prover", "--version").splitlines()[0] if run("tamarin-prover", "--version") else "",
            "maude": run("maude", "--version"), "chromium": "Playwright 1.63.0 bundled Chromium",
            "started_at": int(time.time())}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--only", nargs="*")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    plan = steps()
    if args.list:
        print("\n".join(name for name, *_ in plan))
        return
    os.chdir(ROOT)
    (OUT / "logs").mkdir(parents=True, exist_ok=True)
    manifest_path = OUT / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() and args.only else {
        "environment": environment(), "steps": {}}
    for name, command, extra, success in plan:
        if args.only and name not in args.only:
            continue
        started = time.time()
        with (OUT / "logs" / f"{name}.log").open("w") as log:
            code = subprocess.run(command, cwd=ROOT, env={**os.environ, **extra}, stdout=log,
                                  stderr=subprocess.STDOUT).returncode
        ok = code != 0 if success == "nonzero" else code == success
        manifest["steps"][name] = {"command": " ".join(command), "exit_status": code, "as_expected": ok,
                                   "duration_s": round(time.time() - started, 1)}
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        print(f"{name:32s} exit {code:3d}  {'ok' if ok else 'UNEXPECTED'}  {time.time() - started:7.1f} s", flush=True)
    failures = [n for n, s in manifest["steps"].items() if not s["as_expected"]]
    print("all steps as expected" if not failures else f"unexpected: {failures}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
