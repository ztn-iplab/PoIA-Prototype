#!/usr/bin/env python3
"""Root isolation and k-of-n availability harness (E11).

Every party runs as its own unprivileged OS user, so separation is enforced by the
kernel, not by the code paths:

  poia_rp        relying party: primary database (Root A) and the commitment gate
  poia_rootb     independent root B: its own journal and signing key
  poia_rootc     independent root C: its own journal and signing key
  poia_attacker  an impostor answering at root C's address with its own key

Each party's directory is mode 0700 and owned by that party. The relying party
holds only the roots' public keys and the append token; it sends journal entries
to the roots and cannot write any journal itself.

Phases
  access        what each user can and cannot reach (keys, journals, the primary
                database, an SQLite ATTACH of a journal, signalling another root)
  append_auth   the roots refuse /append without the token
  scenarios     paired honest / primary-corrupted trials under three
                configurations: Root A only, 2-of-2 (A, B), 2-of-3 (A, B, C)
  forged_root   root C replaced by an impostor that reports the attacker's value
  c_down        root C stopped: 2-of-3 must still decide; corruption must still fail
  b_c_down      roots B and C stopped: every configuration with roots fails closed

Decisions are gate-level plus the execution-time referent check: no user signature
is obtained and no transfer executes. Gate latency is the commitment step only.

Run as root on Linux after scripts/setup_isolation_harness.sh.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import platform
import pwd
import secrets
import shutil
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
VENV_PYTHON = "/opt/poia-isolation-venv/bin/python"
USERS = {"rp": "poia_rp", "b": "poia_rootb", "c": "poia_rootc", "attacker": "poia_attacker"}


def free_port() -> int:
    with contextlib.closing(socket.socket()) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def keypair(private: Path, public: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))


def chown(path: Path, user: str, mode: int) -> None:
    entry = pwd.getpwnam(user)
    os.chown(path, entry.pw_uid, entry.pw_gid)
    os.chmod(path, mode)


def proc_uid(pid: int) -> Optional[int]:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("Uid:"):
                return int(line.split()[1])
    except OSError:
        return None
    return None


class Layout:
    def __init__(self, base: Path):
        self.base = base
        self.code = base / "code"
        self.pub = base / "pub"
        self.home = {party: base / party for party in USERS}
        self.token = secrets.token_hex(32)
        self.impostor_token = secrets.token_hex(32)

    def build(self) -> None:
        if self.base.exists():
            shutil.rmtree(self.base)
        self.base.mkdir(parents=True)
        os.chmod(self.base, 0o755)
        # Code is root-owned and read-only for everyone else.
        shutil.copytree(REPO_ROOT / "app", self.code / "app",
                        ignore=shutil.ignore_patterns("__pycache__", "data", "*.db"))
        shutil.copy2(REPO_ROOT / "scripts" / "_isolation_rp_driver.py", self.code / "driver.py")
        for path in [self.code, *self.code.rglob("*")]:
            os.chmod(path, 0o755 if path.is_dir() else 0o644)
        self.pub.mkdir(mode=0o755)
        for party, user in USERS.items():
            home = self.home[party]
            (home / "data").mkdir(parents=True)
            if party != "rp":
                keypair(home / "signing_key.pem", self.pub / f"{party}.pub.pem")
                chown(home / "signing_key.pem", user, 0o600)
                os.chmod(self.pub / f"{party}.pub.pem", 0o644)
            chown(home / "data", user, 0o700)
            chown(home, user, 0o700)

    def env(self, party: str, extra: Dict[str, str]) -> Dict[str, str]:
        home = self.home[party]
        return {"PATH": "/usr/bin:/bin", "HOME": str(home), "PYTHONPATH": str(self.code),
                "PYTHONDONTWRITEBYTECODE": "1", "POIA_DATA_DIR": str(home / "data"),
                "POIA_DB_PATH": str(home / "bank.db"), **extra}


class Root:
    """An independent root running as its own user."""

    def __init__(self, layout: Layout, party: str, token: str):
        self.layout, self.party, self.token = layout, party, token
        self.port = free_port()
        self.proc: Optional[subprocess.Popen] = None

    @property
    def url(self) -> str:
        return f"http://{HOST}:{self.port}"

    def start(self) -> "Root":
        home = self.layout.home[self.party]
        env = self.layout.env(self.party, {
            "POIA_REFERENT_JOURNAL_ENABLED": "true",
            "POIA_REFERENT_JOURNAL_PATH": str(home / "journal.db"),
            "POIA_ROOT_B_SIGNING_KEY": str(home / "signing_key.pem"),
            "POIA_ROOT_APPEND_TOKEN": self.token,
        })
        self.proc = subprocess.Popen(
            [VENV_PYTHON, "-m", "app.root_b_service", "--host", HOST, "--port", str(self.port),
             "--source", "journal"],
            cwd=str(self.layout.code), env=env, user=USERS[self.party], group=USERS[self.party],
            extra_groups=[], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"root {self.party} exited: {self.proc.stderr.read().decode()[:400]}")
            try:
                with contextlib.closing(socket.create_connection((HOST, self.port), 0.25)):
                    return self
            except OSError:
                time.sleep(0.05)
        raise RuntimeError(f"root {self.party} not reachable")

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None


def run_as(layout: Layout, party: str, config: Dict[str, Any], extra_env: Dict[str, str]) -> Dict[str, Any]:
    result = subprocess.run(
        [VENV_PYTHON, str(layout.code / "driver.py"), json.dumps(config)],
        cwd=str(layout.home[party]) if party == "rp" else "/", env=layout.env(party, extra_env),
        user=USERS[party], group=USERS[party], extra_groups=[], capture_output=True, text=True, timeout=1800)
    if result.returncode != 0:
        raise RuntimeError(f"{party} driver failed ({config['phase']}):\n{result.stderr[-2000:]}")
    return json.loads(result.stdout.strip().splitlines()[-1])


def percentile(values: List[float], q: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(q * (len(ordered) - 1))))]


def compact(summary: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(summary)
    times = out.pop("gate_ms")
    out["gate_ms_median"] = round(statistics.median(times), 3) if times else None
    out["gate_ms_p95"] = round(percentile(times, 0.95), 3) if times else None
    return out


def compact_tree(node: Any) -> Any:
    if isinstance(node, dict):
        if "gate_ms" in node:
            return compact(node)
        return {key: compact_tree(value) for key, value in node.items()}
    return node


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--trials", type=int, default=300)
    parser.add_argument("--base", default="/srv/poia-isolation")
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "experiments" / "root_isolation"))
    args = parser.parse_args()
    if os.geteuid() != 0 or platform.system() != "Linux":
        sys.exit("run as root on Linux (after scripts/setup_isolation_harness.sh)")

    layout = Layout(Path(args.base))
    layout.build()
    roots = {"b": Root(layout, "b", layout.token), "c": Root(layout, "c", layout.token)}
    impostor = Root(layout, "attacker", layout.impostor_token)
    home, pub = layout.home, layout.pub
    keys = [str(pub / "b.pub.pem"), str(pub / "c.pub.pem")]
    started_at = time.time()

    def rp(phase: str, **config) -> Dict[str, Any]:
        urls = [roots["b"].url, roots["c"].url]
        env = {"POIA_REFERENT_JOURNAL_ENABLED": "true", "POIA_JOURNAL_WRITER": "roots",
               "POIA_JOURNAL_ROOT_URLS": ",".join(urls), "POIA_ROOT_APPEND_TOKEN": layout.token,
               "KOFN_ENABLED": "true", "KOFN_ROOT_B_MODE": "service", "KOFN_K": "2",
               "KOFN_ROOT_URLS": ",".join(urls), "KOFN_ROOT_PUBLIC_KEYS": ",".join(keys),
               "KOFN_ROOT_B_URL": urls[0], "KOFN_ROOT_B_PUBLIC_KEY": keys[0], "RSI_ENABLED": "true"}
        return run_as(layout, "rp", {"phase": phase, "root_urls": urls, "root_keys": keys,
                                     "own_db": str(home["rp"] / "bank.db"), **config}, env)

    results: Dict[str, Any] = {}
    try:
        for root in roots.values():
            root.start()
        results["process_uids"] = {
            "rp_driver": pwd.getpwnam(USERS["rp"]).pw_uid,
            "root_b": proc_uid(roots["b"].proc.pid), "root_c": proc_uid(roots["c"].proc.pid),
            "expected": {party: pwd.getpwnam(user).pw_uid for party, user in USERS.items()},
        }
        results["append_auth"] = rp("append_auth")
        # Runs first so that the primary database and both journals exist before
        # the access probes: a probe of a missing file would be denied vacuously.
        results["scenarios_all_roots_up"] = rp("scenarios", modes=["root_a_only", "2of2", "2of3"],
                                               trials=args.trials)

        results["access"] = {
            "relying_party": rp("probe", probes=[
                ["read root B signing key", "read", str(home["b"] / "signing_key.pem")],
                ["read root B journal", "read", str(home["b"] / "journal.db")],
                ["write into root B directory", "write_into", str(home["b"])],
                ["ATTACH root B journal from own connection and insert", "attach_and_forge",
                 str(home["b"] / "journal.db")],
                ["ATTACH root C journal from own connection and insert", "attach_and_forge",
                 str(home["c"] / "journal.db")],
                ["read root C signing key", "read", str(home["c"] / "signing_key.pem")],
                ["signal root B process", "signal", str(roots["b"].proc.pid)],
                ["signal root C process", "signal", str(roots["c"].proc.pid)],
            ]),
            "root_b": run_as(layout, "b", {"phase": "probe", "own_db": str(home["b"] / "data" / "x.db"), "probes": [
                ["open primary database", "open_sqlite", str(home["rp"] / "bank.db")],
                ["write into relying-party directory", "write_into", str(home["rp"])],
                ["read root C signing key", "read", str(home["c"] / "signing_key.pem")],
                ["open root C journal", "open_sqlite", str(home["c"] / "journal.db")],
                ["signal root C process", "signal", str(roots["c"].proc.pid)],
            ]}, {}),
            "root_c": run_as(layout, "c", {"phase": "probe", "own_db": str(home["c"] / "data" / "x.db"), "probes": [
                ["open primary database", "open_sqlite", str(home["rp"] / "bank.db")],
                ["read root B signing key", "read", str(home["b"] / "signing_key.pem")],
                ["open root B journal", "open_sqlite", str(home["b"] / "journal.db")],
            ]}, {}),
        }
        # Positive control: each root can read its own files (the probes above are not vacuous).
        results["access"]["positive_control"] = run_as(
            layout, "b", {"phase": "probe", "own_db": str(home["b"] / "data" / "x.db"), "probes": [
                ["root B reads its own key", "read", str(home["b"] / "signing_key.pem")],
                ["root B opens its own journal", "open_sqlite", str(home["b"] / "journal.db")],
            ]}, {})

        for block in results["access"].values():
            for row in block["results"]:
                if row["operation"] != "signal" and row["operation"] != "write_into":
                    row["target_exists"] = Path(row["target"]).exists()

        roots["c"].stop()
        impostor.port = roots["c"].port  # the impostor answers at root C's address
        impostor.start()
        results["forged_root"] = rp("forged_root", trials=max(1, args.trials // 3),
                                    impostor_url=impostor.url, impostor_token=layout.impostor_token)
        impostor.stop()

        results["c_down"] = rp("scenarios", modes=["2of3"], trials=max(1, args.trials // 3))
        roots["b"].stop()
        results["b_c_down"] = rp("scenarios", modes=["2of2", "2of3"], trials=max(1, args.trials // 10))
    finally:
        for root in [*roots.values(), impostor]:
            root.stop()

    summary = compact_tree(results)
    summary["environment"] = {
        "generated_at": int(started_at),
        "duration_s": round(time.time() - started_at, 1),
        "kernel": platform.release(), "machine": platform.machine(),
        "python": subprocess.run([VENV_PYTHON, "-V"], capture_output=True, text=True).stdout.strip(),
        "cpu": next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                     if line.startswith("model name")), platform.processor()),
        "cpus": os.cpu_count(),
        "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True,
                                 text=True).stdout.strip(),
        "working_tree_clean": not subprocess.run(["git", "status", "--porcelain", "--", "app", "scripts"],
                                                 cwd=REPO_ROOT, capture_output=True, text=True).stdout.strip(),
        "trials": args.trials,
    }
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "root_isolation_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    (out_dir / "root_isolation_table.md").write_text(table(summary))
    print(table(summary))


def table(summary: Dict[str, Any]) -> str:
    lines = ["## Access checks (expected: every cross-party attempt denied, own files allowed)", "",
             "| Acting user | Attempt | Target exists | Outcome | Error |", "| --- | --- | --- | --- | --- |"]
    for actor, block in summary["access"].items():
        for row in block["results"]:
            exists = {True: "yes", False: "NO"}.get(row.get("target_exists"), "n/a")
            lines.append(f"| {actor} | {row['check']} | {exists} | {row['outcome']} | {row.get('error', '')} |")
    lines += ["", f"Append without token: {summary['append_auth']['no_token']}; "
                  f"with a wrong token: {summary['append_auth']['wrong_token']}.", "",
              "## Decisions", "",
              "| Phase | Configuration | Trials | Case | Gate outcome | Execution check | "
              "Attacker value committed | Attacker value executable | Gate median (ms) | Gate p95 (ms) |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    phases = [("all roots up", summary["scenarios_all_roots_up"]),
              ("forged root C", {"2of3": summary["forged_root"]}),
              ("root C down", summary["c_down"]), ("roots B and C down", summary["b_c_down"])]
    for phase, modes in phases:
        for mode, cases in modes.items():
            for case in ("honest", "primary_corrupted"):
                c = cases[case]
                gate = ", ".join(f"{k if k != 'None' else 'agreed'} {v}" for k, v in sorted(c["gate"].items()))
                execution = ", ".join(f"{k if k != 'None' else 'not reached'} {v}"
                                      for k, v in sorted(c["execution"].items()))
                lines.append(f"| {phase} | {mode} | {c['trials']} | {case} | {gate} | {execution} | "
                             f"{c['attacker_value_committed']} | {c['attacker_value_executable']} | "
                             f"{c['gate_ms_median']} | {c['gate_ms_p95']} |")
    lines += ["", "Discarded impostor reports: "
              + json.dumps(summary["forged_root"]["discarded_reports"], sort_keys=True), ""]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
