#!/usr/bin/env python3
"""Fresh Tamarin run with per-lemma statistics for every theory the paper reports.

Each lemma is proved on its own (``--prove=<lemma>``), so its time and step count
are its own. Lemmas marked ``reuse`` earlier in a theory are assumed while a later
lemma is proved, exactly as in a whole-theory run; each of them is itself proved in
its own run. Per lemma the runner records the outcome, steps, processing time, and
how the proof was steered: Tamarin's default heuristic, or the goal-ranking oracle
(``heuristic=o``, formal-models/oracle), plus ``use_induction``, ``reuse`` and
``hide_lemma``. An oracle only orders proof goals; Tamarin checks every step.

Exit status is non-zero if any outcome differs from the expected one.

    python3 scripts/run_formal_statistics.py
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FM = ROOT / "formal-models"
CA = FM / "combined_adversary"
ORACLE = ["--oraclename=" + str(FM / "oracle")]

# theory -> (file, extra flags, {lemma: expected outcome}); "verified" for an
# exists-trace lemma means Tamarin found the trace (the attack, for falsification lemmas).
THEORIES = {
    "Core (earlier work)": (FM / "poia_protocol_baseline.spthy", [], {
        "protocol_executable": "verified", "no_execution_without_matching_intent": "verified",
        "nonce_freshness": "verified", "replay_resistance": "verified", "intent_non_transferability": "verified",
        "context_confinement": "verified", "session_compromise_does_not_imply_execution": "verified",
        "action_substitution_impossibility": "verified"}),
    "Referent-State Integrity": (FM / "referent_state_integrity.spthy", [], {
        "legacy_executable": "verified", "rsi_executable": "verified",
        "legacy_vulnerable_to_referent_substitution": "verified",
        "rsi_accept_uses_committed_version": "verified", "superseded_version_never_read": "verified",
        "rsi_prevents_referent_substitution": "verified"}),
    "k-of-n Confinement": (FM / "kofn_confinement.spthy", [], {
        "k1_executable": "verified", "k2_executable": "verified",
        "k1_vulnerable_to_single_root_compromise": "verified",
        "k2_resists_single_root_compromise": "verified", "k2_never_signs_substituted_value": "verified"}),
    "Full-lifecycle composition": (FM / "full_lifecycle_non_reconstitution.spthy", [], {
        "pipeline_executable": "verified", "full_lifecycle_non_reconstitution": "verified",
        "weak_pipeline_vulnerable_to_single_compromise": "verified"}),
    "Composition, two actions": (CA / "composition_two_action.spthy", [], {
        "pipeline_executable": "verified", "full_lifecycle_non_reconstitution": "verified",
        "combined_adversary_reachable": "verified"}),
    "Composition, two actions, agreement removed": (CA / "composition_two_action_no_agreement.spthy", [], {
        "pipeline_executable": "verified", "full_lifecycle_non_reconstitution": "falsified",
        "noagree_attack_shape": "verified"}),
    "Composition, one action, re-check removed": (CA / "composition_one_action_no_rsi.spthy", [], {
        "pipeline_executable": "verified", "full_lifecycle_non_reconstitution": "falsified",
        "norsi_attack_shape": "verified"}),
    "Composition, three actions": (CA / "composition_three_action.spthy", [], {
        "pipeline_executable": "verified", "full_lifecycle_non_reconstitution": "falsified"}),
    "Composition, two actions, fresh mutation, agreement removed": (
        CA / "composition_two_action_fresh_mutation_no_agreement.spthy", [], {
            "pipeline_executable": "verified", "full_lifecycle_non_reconstitution": "verified"}),
    "Atomic referent binding": (FM / "atomic_referent_binding.spthy", ["--bound=10", *ORACLE], {
        "executable": "verified", "single_execution": "verified", "resource_origin": "verified",
        "version_origin": "verified", "key_secrecy": "verified", "approval_origin": "verified",
        "signature_origin": "verified", "causal_authorization": "verified",
        "retired_version_not_read": "verified", "no_execution_after_version_change": "verified"}),
    "Atomic binding, signature check removed": (FM / "proofs" / "without_signature.spthy",
                                                ["--bound=20", "--stop-on-trace=BFS"],
                                                {"causal_authorization": "falsified"}),
    "Atomic binding, live-version guard removed": (FM / "proofs" / "without_current_version.spthy",
                                                   ["--bound=20", "--stop-on-trace=BFS"],
                                                   {"no_execution_after_version_change": "falsified"}),
}

LEMMA_HEADER = re.compile(r"^lemma\s+(\w+)\s*(\[[^\]]*\])?\s*:\s*\n?\s*(all-traces|exists-trace)?", re.M)


def lemma_attributes(source: str):
    out = {}
    for match in LEMMA_HEADER.finditer(source):
        name, attrs, kind = match.group(1), match.group(2) or "", match.group(3) or "all-traces"
        out[name] = {
            "kind": kind,
            "heuristic": "oracle (goal ranking)" if re.search(r"heuristic\s*=\s*o", attrs) else "default",
            "induction": "use_induction" in attrs, "reuse": "reuse" in attrs,
            "hidden_lemmas": re.findall(r"hide_lemma\s*=\s*(\w+)", attrs),
        }
    return out


def prove(path: Path, lemma: str, flags, timeout: int):
    command = ["tamarin-prover", str(path), f"--prove={lemma}", "--quit-on-warning", *flags]
    started = time.perf_counter()
    try:
        result = subprocess.run(command, cwd=path.parent, capture_output=True, text=True, timeout=timeout,
                                env={**os.environ, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
        output = result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return {"outcome": "timeout", "steps": None, "processing_s": None,
                "wall_s": round(time.perf_counter() - started, 2), "command": command}
    wall = time.perf_counter() - started
    summary = output[output.find("summary of summaries"):]
    line = re.search(rf"^\s*{lemma} \((?:all-traces|exists-trace)\): (verified|falsified[^(]*|analysis incomplete)"
                     rf" \((\d+) steps\)", summary, re.M)
    processing = re.search(r"processing time: ([0-9.]+)s", summary)
    return {"outcome": line.group(1).split(" - ")[0].strip() if line else "error",
            "steps": int(line.group(2)) if line else None,
            "processing_s": float(processing.group(1)) if processing else None,
            "wall_s": round(wall, 2), "command": command,
            "log_tail": None if line else output[-1500:]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--timeout", type=int, default=3600, help="per lemma, seconds")
    parser.add_argument("--only", help="run one theory (its name in THEORIES)")
    parser.add_argument("--out-dir", default=str(ROOT / "experiments" / "formal_statistics"))
    args = parser.parse_args()
    versions = subprocess.run(["tamarin-prover", "--version"], capture_output=True, text=True).stdout
    maude = subprocess.run(["maude", "--version"], capture_output=True, text=True).stdout.strip()
    results, failures = {}, []
    for theory, (path, flags, expected) in THEORIES.items():
        if args.only and args.only != theory:
            continue
        source = path.read_text()
        attributes = lemma_attributes(source)
        missing = set(expected) - set(attributes)
        if missing:
            failures.append(f"{theory}: lemmas not in file: {sorted(missing)}")
        rows = {}
        for lemma, want in expected.items():
            outcome = prove(path, lemma, flags, args.timeout)
            row = {**attributes.get(lemma, {}), **outcome, "expected": want}
            rows[lemma] = row
            ok = outcome["outcome"] == want
            if not ok:
                failures.append(f"{theory} / {lemma}: {outcome['outcome']} (expected {want})")
            print(f"{theory:58s} {lemma:48s} {outcome['outcome']:10s} {outcome['steps']!s:>6} steps "
                  f"{outcome['processing_s']!s:>8} s  {'ok' if ok else 'MISMATCH'}", flush=True)
        results[theory] = {"file": str(path.relative_to(ROOT)), "flags": flags,
                           "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "lemmas": rows}
    summary = {"tool": {"tamarin": re.search(r"tamarin-prover ([\d.]+)", versions).group(1), "maude": maude,
                        "oracle_sha256": hashlib.sha256((FM / "oracle").read_bytes()).hexdigest()},
               "machine": {"cpus": os.cpu_count(), "python": sys.version.split()[0]},
               "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                                        text=True).stdout.strip(),
               "theories": results, "failures": failures}
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    name = "formal_statistics" if not args.only else "formal_statistics_partial"
    (out / f"{name}.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    lines = ["| Theory | Lemma | Kind | Result | Steps | Time (s) | Heuristic | Induction | Reuse |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for theory, block in results.items():
        for lemma, r in block["lemmas"].items():
            lines.append(f"| {theory} | {lemma} | {r.get('kind', '')} | {r['outcome']} | {r['steps']} | "
                         f"{r['processing_s']} | {r.get('heuristic', '')} | {'yes' if r.get('induction') else ''} | "
                         f"{'yes' if r.get('reuse') else ''} |")
    (out / f"{name}.md").write_text("\n".join(lines) + "\n")
    print("\n".join(failures) if failures else "all outcomes as expected")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
