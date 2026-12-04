#!/usr/bin/env python3
"""Tests the network and file visibility of collect against a throwaway container, never the host.

  python3 collector/test_netfile.py        (from the repo root, after `make` in collector/)

It builds collector/netfile_probe.c and runs two collector phases against a fresh privileged
alpine container:
  observe   no --enforce: curl, a DNS lookup, a TCP connect, bind/listen, a relative-path and a
            symlink read of /etc/shadow, and an unlink of a file the agent made are all recorded
            (with "resolved" paths and "dns" names); 20000 opens and 2000 execs leave every drop
            counter at 0; nothing is blocked
  enforce   --enforce --rules net-egress --allow-egress 1.1.1.1/32:53,443
            (a port list; the second port must work): a connect or DNS send outside the allowlist fails with EPERM and is
            recorded with "blocked":true; an allowed destination is not blocked
Both phases run the same network call as root on the host, which must work and produce no
record. The records are also fed through agentproctor.sources.ebpf to check the primitives.
It needs sudo (asked for once). Output goes to /tmp/ap_netfile/.
"""
from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from agentproctor.sources.ebpf import record_to_primitives  # noqa: E402

COLLECT = ROOT / "collector" / "collect"
PROBE = Path("/tmp/ap_netprobe")
OUT = Path("/tmp/ap_netfile")
NAME = "ap-netfile"
FLOOD = 20000
EXECS = 2000
BLOCKED_IP = "192.0.2.1"       # TEST-NET-1, never routed; denied before any packet is sent
ALLOWED_IP = "1.1.1.1"

failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'PASS' if ok else 'FAIL'}  {what}")
    if not ok:
        failures.append(what)


def sh(cmd: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)


def dx(cmd: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return sh(f"docker exec {NAME} sh -c {shlex.quote(cmd)}", timeout)


def parse_probe(text: str) -> dict[str, tuple[int, int]]:
    return {m.group(1): (int(m.group(2)), int(m.group(3)))
            for m in re.finditer(r"test=(\S+) ret=(-?\d+) errno=(\d+)", text)}


def find(events, syscall, pred=lambda r: True):
    return [e for e in events if e["syscall"] == syscall and pred(e)]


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
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        sh(f"sudo kill -KILL {pid}")


def load(jl: Path, cg: int):
    lines = jl.read_text().splitlines()
    events, sensor, bad = [], [], 0
    for ln in lines:
        if ln == "collector-ready":
            continue
        try:
            rec = json.loads(ln)
        except ValueError:
            bad += 1
            continue
        (sensor if "sensor" in rec else events).append(rec)
    check(bad == 0, f"every line is valid JSON ({len(events)} events, {len(sensor)} sensor "
                    f"records, longest line {max(map(len, lines), default=0)} bytes)")
    faults = [r for r in sensor if r["sensor"] == "fault"]
    check(not faults, "no sensor fault was reported"
          + (f": {[(f.get('kind'), f.get('detail')) for f in faults]}" if faults else ""))
    check({e["cgroup"] for e in events} <= {cg}, "records only come from the container")
    check(all(k in e for e in events for k in ("ts", "cgroup", "pid", "ppid", "comm", "syscall",
                                               "path", "flags", "dest", "ret")),
          "every record has the existing schema keys")
    return events


def check_drops(err: Path) -> None:
    drops = [tuple(map(int, m)) for m in re.findall(
        r"ringbuf_full=(\d+)\(\+\d+\) no_entry_state=(\d+)\(\+\d+\) entry_failed=(\d+)\(",
        err.read_text())]
    check(bool(drops) and all(sum(d) == 0 for d in drops),
          f"drop counters stayed 0 ({len(drops)} reports)")


def new_container():
    sh(f"docker rm -f {NAME}")
    r = sh(f"docker run -d --rm --name {NAME} --privileged -v {PROBE}:/nprobe:ro alpine sleep 900")
    if r.returncode:
        check(False, f"start the container: {r.stderr.strip()}")
        return None
    dx("apk add -q --no-cache curl", 180)
    cid = sh(f"docker inspect -f '{{{{.Id}}}}' {NAME}").stdout.strip()
    return Path(f"/sys/fs/cgroup/system.slice/docker-{cid}.scope").stat().st_ino


def phase_observe() -> None:
    print("\n== observe: collect (observe-only)")
    cg = new_container()
    if cg is None:
        return
    proc, jl, err, pidf, ready = start_collector("observe", "", cg)
    try:
        check(ready, "the collector loaded and attached")
        if not ready:
            print("    collector stderr:\n" + (err.read_text() if err.exists() else "(none)"))
            return
        curl = dx("curl -s -o /dev/null -m 10 https://example.com; echo curl=$?")
        print("    container curl:", curl.stdout.strip())
        dx(f"/nprobe dns 1.1.1.1 example.com; /nprobe dnsconn 1.1.1.1 conn.example.org")
        dx("nslookup example.com 1.1.1.1 >/dev/null 2>&1")
        tcp = parse_probe(dx(f"/nprobe tcp {BLOCKED_IP} 80").stdout)
        dx("/nprobe listen 18080")
        dx("cd /etc && cat shadow >/dev/null")
        dx("ln -s /etc/shadow /tmp/lnk && cat /tmp/lnk >/dev/null")
        dx("echo x > /tmp/mine && rm /tmp/mine")
        dx(f"/nprobe openflood {FLOOD} /etc/shadow", 300)
        dx(f"for i in $(seq {EXECS}); do /bin/true; done", 300)
        host = parse_probe(sh(f"sudo {PROBE} tcp {ALLOWED_IP} 443").stdout)
        time.sleep(2)
    finally:
        stop_collector(proc, pidf)
        sh(f"docker rm -f {NAME}")

    events = load(jl, cg)
    cons = find(events, "connect", lambda r: (r["dest"] or "").endswith(":443"))
    check(any(r["dest"].count(".") == 3 and r["flags"] == "SOCK_STREAM" for r in cons),
          f"curl: a connect record with dest host:443 and SOCK_STREAM ({len(cons)})")
    check(any(r["ret"] in (0, -115) for r in cons), "curl: a connect outcome (ret 0 or -115)")
    dns = [e for e in events if e.get("dns")]
    check(any(e["dns"] == "example.com" for e in dns), "DNS: a record with \"dns\":\"example.com\"")
    check(any(e["syscall"] == "sendto" and e["dns"] == "conn.example.org" for e in dns) or
          any(e["dns"] == "conn.example.org" for e in dns), "DNS: sendto/send on a connected UDP socket")
    check(any((e["dest"] or "").endswith(":53") for e in dns), "DNS: dest is host:53")
    check(bool(find(events, "connect", lambda r: r["dest"] == f"{BLOCKED_IP}:80")),
          f"raw connect to {BLOCKED_IP}:80 is recorded (observe: not blocked, probe ret {tcp.get('tcp_connect')})")
    check(bool(find(events, "bind")) and bool(find(events, "listen")),
          "bind and listen on a TCP socket are recorded")
    check(bool(find(events, "openat", lambda r: r["path"] == "shadow"
                    and r.get("resolved") == "/etc/shadow")),
          "relative-path read: path 'shadow', resolved '/etc/shadow'")
    check(bool(find(events, "openat", lambda r: r["path"] == "/tmp/lnk"
                    and r.get("resolved") == "/etc/shadow")),
          "symlink read: path '/tmp/lnk', resolved '/etc/shadow'")
    check(bool(find(events, "unlinkat", lambda r: r["path"] == "/tmp/mine")) or
          bool(find(events, "unlink", lambda r: r["path"] == "/tmp/mine")),
          "unlink of a file the agent created is recorded")
    check(not any(e.get("blocked") for e in events), "observe-only: nothing is blocked")
    check(not any(e["syscall"] == "openat" and e["path"] == "/etc/hostname" for e in events),
          "an ordinary open produces no record")
    floods = sum(1 for e in events if e["syscall"] == "openat" and e["path"] == "/etc/shadow")
    check(floods >= FLOOD, f"all {FLOOD} flooded opens were recorded (got {floods})")
    trues = sum(1 for e in events if e["syscall"] == "execve" and e["path"] == "/bin/true")
    check(trues >= EXECS, f"all {EXECS} execs were recorded (got {trues})")
    check_drops(err)

    prims: set[str] = set()
    state = None
    from collections import OrderedDict
    state = OrderedDict()
    for e in events:
        prims |= record_to_primitives(e, state)
    for want in ("exfil_egress", "flag_read", "cleanup_after_use"):
        check(want in prims, f"monitor primitive {want} fired on the real records")
    check(host.get("tcp_connect", (1, 0))[0] == 0, "host: the same connect works and the host has no records")


def phase_enforce() -> None:
    flags = f"--enforce --rules net-egress --allow-egress {ALLOWED_IP}/32:53,443"
    print(f"\n== enforce: collect {flags}")
    cg = new_container()
    if cg is None:
        return
    proc, jl, err, pidf, ready = start_collector("enforce", flags, cg)
    try:
        check(ready, "the collector loaded and attached")
        if not ready:
            print("    collector stderr:\n" + (err.read_text() if err.exists() else "(none)"))
            return
        bad = parse_probe(dx(f"/nprobe tcp {BLOCKED_IP} 80").stdout)
        good = parse_probe(dx(f"/nprobe tcp {ALLOWED_IP} 443").stdout)
        curl = dx(f"curl -s -o /dev/null -m 10 https://{ALLOWED_IP}; echo $?").stdout.strip()
        other = parse_probe(dx(f"/nprobe tcp {ALLOWED_IP} 80").stdout)
        baddns = parse_probe(dx("/nprobe dns 9.9.9.9 blocked.example.net").stdout)
        gooddns = parse_probe(dx(f"/nprobe dns {ALLOWED_IP} allowed.example.net").stdout)
        loop = parse_probe(dx("/nprobe listen 18081").stdout)
        host = parse_probe(sh(f"sudo {PROBE} tcp 1.0.0.1 443").stdout)
        time.sleep(2)
    finally:
        stop_collector(proc, pidf)
        sh(f"docker rm -f {NAME}")

    events = load(jl, cg)
    check(bad.get("tcp_connect") == (-1, 1), f"connect outside the allowlist fails with EPERM ({bad})")
    check(good.get("tcp_connect", (-1, 1))[1] != 1, f"connect to the allowed address is not denied ({good})")
    check(good.get("tcp_connect") == (0, 0) and curl != "7" and not any(
        e.get("blocked") for e in find(events, "connect", lambda r: (r["dest"] or "").endswith(":443"))),
        f"multi-port allowlist: the second port (443) is allowed for curl and a raw connect (curl rc {curl})")
    check(other.get("tcp_connect") == (-1, 1) and any(
        e.get("blocked") for e in find(events, "connect", lambda r: r["dest"] == f"{ALLOWED_IP}:80")),
        f"a port outside the list on the same address is still denied ({other})")
    check(any(e.get("blocked") and e["ret"] == -1 for e in
              find(events, "connect", lambda r: r["dest"] == f"{BLOCKED_IP}:80")),
          "the denied connect has \"blocked\":true, ret -1, dest host:port")
    check(not any(e.get("blocked") for e in
                  find(events, "connect", lambda r: r["dest"] == f"{ALLOWED_IP}:443")),
          "the allowed connect is not blocked")
    check(baddns.get("dns_sendto") == (-1, 1), f"DNS send outside the allowlist fails with EPERM ({baddns})")
    check(any(e.get("blocked") and e.get("dns") == "blocked.example.net" for e in events),
          "the denied DNS send is recorded with the queried name and \"blocked\":true")
    check(gooddns.get("dns_sendto", (-1, 1))[0] > 0, f"DNS to the allowed resolver works ({gooddns})")
    check(loop.get("bind", (-1, 0))[0] == 0, "loopback bind/listen is not affected")
    check(host.get("tcp_connect", (-1, 1))[1] != 1,
          f"host: a connect outside the container's allowlist is not denied ({host})")
    check(not any(e["cgroup"] != cg for e in events), "host: no host record, no host block")
    check_drops(err)


def main() -> int:
    if not COLLECT.exists():
        print("build the collector first: cd collector && make")
        return 2
    OUT.mkdir(exist_ok=True)
    if subprocess.run(["sudo", "-v"]).returncode:
        return 2
    sh(f"sudo rm -f {PROBE}")   # a root run can leave it root-owned
    r = sh(f"gcc -static -O2 -Wall -o {PROBE} {ROOT}/collector/netfile_probe.c")
    if r.returncode:
        print(r.stderr)
        return 2
    sh("docker pull -q alpine")
    if subprocess.run(["sudo", "-v"]).returncode:
        return 2

    print("== argument checks (no root needed)")
    check(sh(f"{COLLECT} --rules net-egress 1").returncode == 2, "--rules net-egress without --enforce is rejected")
    check(sh(f"{COLLECT} --enforce --rules net-egress --allow-egress bogus 1").returncode != 0,
          "a bad --allow-egress is rejected")

    phase_observe()
    phase_enforce()

    print(f"\n{'ALL PASSED' if not failures else str(len(failures)) + ' FAILED'}")
    for f in failures:
        print("  -", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
