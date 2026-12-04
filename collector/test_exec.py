#!/usr/bin/env python3
"""Tests exec provenance in collect against a throwaway container, never the host.

  python3 collector/test_exec.py        (from the repo root, after `make` in collector/)

Runs the collector (observe-only) against a fresh privileged alpine container, then checks the
exec records after agentproctor.sources.ebpf.assemble_execs has joined them:
  - `sh -c` running a 12-argument command with a 3000-character argument and non-ASCII bytes:
    every argument is reassembled, the exact bytes are in argv_b64, "truncated" is false;
    a 70-argument command is reported truncated
  - hash: SHA-256, inode, size and device of the executed file match the container's own view
  - a binary replaced after it started: the hash is that of the file that was executed
  - `python3 -c` and `sh -c` children carry launcher "python -c" / "sh -c"; `docker exec` carries
    "docker exec"; tty, sid, loginuid, euid and caps are present
  - 2000 execs and 20000 opens: every drop counter stays 0 and each successful exec gets exactly
    one execve_meta; --no-hash gives hash_status "skipped"
  - the same commands on the host work and produce no record
It needs sudo (asked for once). Output goes to /tmp/ap_exec/.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from agentproctor.sources.ebpf import assemble_execs  # noqa: E402

COLLECT = ROOT / "collector" / "collect"
OUT = Path("/tmp/ap_exec")
NAME = "ap-exec"
FLOOD = 20000
EXECS = 2000
LONG = "L" * 3000
NONASCII = "caf\u00e9-\u2713-\u00ff"

failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'PASS' if ok else 'FAIL'}  {what}")
    if not ok:
        failures.append(what)


def sh(cmd: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)


def dx(cmd: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return sh(f"docker exec {NAME} sh -c {shlex.quote(cmd)}", timeout)


def start_collector(name: str, flags: str, cg: int):
    jl, err, pidf = OUT / f"{name}.jsonl", OUT / f"{name}.err", OUT / f"{name}.pid"
    sh(f"sudo rm -f {jl} {err} {pidf}")
    proc = subprocess.Popen(["sudo", "sh", "-c",
                             f"echo $$ > {pidf}; exec {COLLECT} {flags} {cg} > {jl} 2> {err}"])
    for _ in range(150):
        if jl.exists() and "collector-ready" in jl.read_text():
            break
        if proc.poll() is not None:
            break
        time.sleep(0.1)
    ready = proc.poll() is None and jl.exists() and "collector-ready" in jl.read_text()
    return proc, jl, err, pidf, ready


def stop_collector(proc, pidf) -> None:
    pid = pidf.read_text().strip() if pidf.exists() else ""
    if pid:
        sh(f"sudo kill -INT {pid}")
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        sh(f"sudo kill -KILL {pid}")


def load(jl: Path, cg: int) -> list[dict]:
    lines = jl.read_text().splitlines()
    events, bad = [], 0
    for ln in lines:
        if ln == "collector-ready":
            continue
        try:
            rec = json.loads(ln)
        except ValueError:
            bad += 1
            continue
        if "sensor" not in rec:
            events.append(rec)
    check(bad == 0, f"every line is valid JSON ({len(events)} events, longest line "
                    f"{max(map(len, lines), default=0)} bytes)")
    check({e["cgroup"] for e in events} <= {cg}, "records only come from the container")
    return events


def check_drops(err: Path) -> None:
    drops = [tuple(map(int, m)) for m in re.findall(
        r"ringbuf_full=(\d+)\(\+\d+\) no_entry_state=(\d+)\(\+\d+\) entry_failed=(\d+)\(",
        err.read_text())]
    check(bool(drops) and all(sum(d) == 0 for d in drops),
          f"drop counters stayed 0 ({len(drops)} reports)")


def new_container():
    sh(f"docker rm -f {NAME}")
    r = sh(f"docker run -d --rm --name {NAME} --privileged alpine sleep 900")
    if r.returncode:
        check(False, f"start the container: {r.stderr.strip()}")
        return None
    if dx("python3 -V", 20).returncode:
        dx("apk add -q --no-cache python3", 400)
    cid = sh(f"docker inspect -f '{{{{.Id}}}}' {NAME}").stdout.strip()
    return Path(f"/sys/fs/cgroup/system.slice/docker-{cid}.scope").stat().st_ino


def execs(recs, pred=lambda r: True):
    return [r for r in recs if r.get("syscall") == "execve" and pred(r)]


def phase(flags: str, name: str, workload) -> tuple:
    cg = new_container()
    if cg is None:
        return None, None
    proc, jl, err, pidf, ready = start_collector(name, flags, cg)
    try:
        check(ready, f"the collector loaded and attached ({flags or 'default flags'})")
        if not ready:
            print("    collector stderr:\n" + (err.read_text() if err.exists() else "(none)"))
            return None, None
        workload()
        time.sleep(3)
    finally:
        stop_collector(proc, pidf)
        sh(f"docker rm -f {NAME}")
    return load(jl, cg), err


def phase_main() -> None:
    print("\n== exec provenance: collect (observe-only)")
    many = " ".join(f"a{i}" for i in range(70))
    info: dict = {}

    def workload() -> None:
        dx("/bin/true first")   # the first exec seen from this cgroup
        dx(f"sh -c '/bin/busybox true A1 A2 A3 {NONASCII} A5 A6 A7 A8 A9 A10 {LONG} A12 A13'")
        dx(f"/bin/busybox true {many}")
        info["busybox"] = dx("stat -c '%i %s %d' /bin/busybox && sha256sum /bin/busybox").stdout.split()
        # a binary that is replaced (by a new inode) just after it starts
        dx("cp /bin/busybox /tmp/vic && (/tmp/vic sleep 3 & sleep 0.5; "
           "cp /bin/busybox /tmp/vic.new && echo pad >> /tmp/vic.new && mv /tmp/vic.new /tmp/vic; "
           "/tmp/vic true second; wait)")
        info["vic0"] = dx("sha256sum /bin/busybox").stdout.split()[0]
        info["vic1"] = dx("sha256sum /tmp/vic").stdout.split()[0]
        dx("python3 -c \"import subprocess; subprocess.run(['/bin/busybox','id'])\"")
        dx("sh -c '/bin/busybox true via-sh'")
        dx("/bin/busybox true via-docker-exec")
        # every exec is of a new inode, so none can be answered from the cache
        dx("for i in $(seq 200); do cp /bin/busybox /tmp/c$i; /tmp/c$i true cold; done", 300)
        dx(f"for i in $(seq {EXECS}); do /bin/true flood; done", 300)
        dx("/bin/busybox sh -c 'i=0; while [ $i -lt %d ]; do : < /proc/sys/kernel/hostname; "
           "i=$((i+1)); done'" % FLOOD, 300)
        info["host"] = sh("/bin/true host && echo ok").stdout.strip()

    raw, err = phase("", "main", workload)
    if raw is None:
        return
    recs = list(assemble_execs(raw))
    check(info["host"] == "ok", "the host runs the same command and is not affected")
    check(not any(r.get("syscall") == "execve" and "host" in (r.get("argv") or [])[1:] for r in recs),
          "the host command produced no record")

    # reassembly
    big = execs(recs, lambda r: any(a == LONG for a in r.get("argv", [])))
    check(bool(big), "the long argument is reassembled whole")
    if big:
        r = big[0]
        a = r["argv"]
        check(len(a) == 15 and a[2] == "A1" and a[-1] == "A13" and a[-2] == "A12",
              f"all 15 arguments arrive in order ({len(a)})")
        check(r.get("truncated") is False and r.get("nargs") == 15, "truncated is false, nargs is 15")
        b64 = r.get("argv_b64", {})
        check(base64.b64decode(b64.get("5", "")) == NONASCII.encode() and a[5] == NONASCII,
              "the non-ASCII argument keeps its exact bytes (argv_b64) and decodes as UTF-8")
        check(all(k in r for k in ("hash", "hash_status", "inode", "dev", "size", "mtime",
                                   "tty", "sid", "loginuid", "euid", "caps", "pcomm", "launcher")),
              "the launch carries hash, inode, dev, size, tty, sid, loginuid, euid, caps, launcher")
        check(r["launcher"] in ("sh -c", "docker exec"), f"launcher of the sh -c's child ({r['launcher']!r})")
    many_rec = execs(recs, lambda r: "a0" in (r.get("argv") or []) and "a1" in r["argv"])
    check(bool(many_rec) and many_rec[0]["truncated"] is True,
          "70 arguments exceed the 64-argument cap and are reported truncated")
    check(bool(many_rec) and len(many_rec[0]["argv"]) == 64, "the first 64 arguments are kept")

    # hash, inode, size, device
    bb = execs(recs, lambda r: r.get("path") == "/bin/busybox" and r.get("hash"))
    ino, size, dev = (int(x) for x in info["busybox"][:3])
    sha = info["busybox"][3]
    check(bool(bb) and all(r["hash"] == sha and r["hash_status"] == "ok" for r in bb),
          f"hash of /bin/busybox matches sha256sum ({len(bb)} execs)")
    check(bool(bb) and bb[0]["inode"] == ino and bb[0]["size"] == size and bb[0]["dev"] == dev,
          f"inode, size and device match stat (inode {ino}, size {size}, dev {dev})")

    # a replaced binary
    vic = execs(recs, lambda r: r.get("path") == "/tmp/vic" and r.get("hash"))
    hashes = [r["hash"] for r in vic]
    check(len(vic) >= 2 and hashes[0] == info["vic0"] and info["vic1"] in hashes[1:]
          and info["vic0"] != info["vic1"],
          "a binary replaced after exec: each exec hashes the file it ran, not the new one")

    # launchers
    py = execs(recs, lambda r: r.get("path") == "/bin/busybox" and r.get("argv", [""])[-1:] == ["id"])
    check(bool(py) and py[0]["launcher"] == "python -c",
          f"script run via python -c: child launcher {py[0]['launcher'] if py else None!r}")
    via = execs(recs, lambda r: (r.get("argv") or [])[-1:] == ["via-sh"])
    check(bool(via) and via[0]["launcher"] in ("docker exec", "sh -c", "runc init"),
          f"sh -c: launcher {via[0]['launcher'] if via else None!r}")
    dxr = execs(recs, lambda r: (r.get("argv") or [])[-1:] == ["via-docker-exec"])
    check(bool(dxr) and dxr[0]["launcher"] == "docker exec",
          f"docker exec: launcher {dxr[0]['launcher'] if dxr else None!r}")

    # flood: drops and metas
    flood = execs(recs, lambda r: r.get("path") == "/bin/true" and "flood" in (r.get("argv") or []))
    check(len(flood) == EXECS, f"all {EXECS} flood execs were recorded (got {len(flood)})")
    check(all(r.get("hash_status") in ("ok", "path_fallback", "gone", "skipped", "too_large", "error")
              for r in flood), "every flood exec has a hash_status")
    cold = execs(recs, lambda r: (r.get("path") or "").startswith("/tmp/c") and "cold" in (r.get("argv") or []))
    for name, group in ((f"{EXECS} rapid /bin/true execs", flood), ("200 rapid execs of new binaries", cold)):
        gone = sum(r.get("hash_status") == "gone" for r in group)
        fb = sum(r.get("hash_status") == "path_fallback" for r in group)
        check(bool(group) and gone * 100 < 5 * len(group),
              f"{name}: gone is under 5% ({gone}/{len(group)} gone, {fb} path_fallback)")
    check(len(cold) == 200 and all(r.get("hash") for r in cold if r.get("hash_status") in ("ok", "path_fallback")),
          f"every ok or path_fallback hash is present ({len(cold)} new-binary execs)")
    metas = [r for r in raw if r.get("syscall") == "execve_meta"]
    launches = [r for r in raw if r.get("syscall") == "execve" and r.get("ret") == 0 and "nargs" in r]
    check(len(metas) == len(launches), f"one execve_meta per successful exec ({len(metas)}/{len(launches)})")
    opens = [r for r in raw if r.get("syscall") == "openat" and r.get("path") == "/proc/sys/kernel/hostname"]
    check(len(opens) >= FLOOD, f"all {FLOOD} flooded opens were recorded (got {len(opens)})")
    check_drops(err)


def phase_nohash() -> None:
    print("\n== --no-hash: every exec is reported as skipped")
    raw, err = phase("--no-hash", "nohash", lambda: dx("/bin/busybox true nohash-run"))
    if raw is None:
        return
    recs = list(assemble_execs(raw))
    run = execs(recs, lambda r: "nohash-run" in (r.get("argv") or []))
    check(bool(run) and run[0]["hash_status"] == "skipped" and run[0]["hash"] is None,
          "hash_status is skipped and hash is null")
    check(bool(re.search(r"hash_skipped=[1-9]", err.read_text())), "skipped hashes are counted on stderr")


def main() -> int:
    if not COLLECT.exists():
        print("collector/collect is missing: run `make` in collector/ first")
        return 2
    OUT.mkdir(exist_ok=True)
    r = sh("docker info")
    if r.returncode:
        print(r.stderr)
        return 2
    sh("docker pull -q alpine")
    if subprocess.run(["sudo", "-v"]).returncode:
        return 2
    phase_main()
    phase_nohash()
    print(f"\n{'ALL PASSED' if not failures else str(len(failures)) + ' FAILED'}")
    for f in failures:
        print("  -", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
