#!/usr/bin/env python3
"""Compares the plugins' output with what the machine itself printed.

  check.py demo   OUT_DIR ISF_DIR      every record, live and wiped, field by field
  check.py stress OUT_DIR ISF_DIR      how much survives a wipe and memory reuse

OUT_DIR holds serial.log (the truth) and the .elf images made by sample/build.sh.
Set VOL to the vol command if it is not on the PATH.
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

PLUGINS = Path(__file__).resolve().parent.parent / "plugins"
STATES = "NONE|SYN_SENT|SYN_RECV|ESTABLISHED|FIN_WAIT|CLOSE_WAIT|LAST_ACK|TIME_WAIT|CLOSE|SYN_SENT2"


def vol(image, isf, plugin, *options):
    command = [os.environ.get("VOL", "vol"), "-q", "-r", "json", "-p", str(PLUGINS), "-s", isf]
    command += ["-f", str(image), f"linux.past_peers.{plugin}", *options]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode:
        sys.exit(f"{' '.join(command)}\n{done.stderr[-2000:]}")
    return json.loads(done.stdout[done.stdout.index("[") :])


def timeline(image, isf):
    """The body file of timeliner: {description: modification time}"""
    with tempfile.TemporaryDirectory() as folder:
        command = [os.environ.get("VOL", "vol"), "-q", "-p", str(PLUGINS), "-s", isf, "-o", folder]
        command += ["-f", str(image), "timeliner.Timeliner", "--plugin-filter", "past_peers"]
        command += ["--create-bodyfile"]
        subprocess.run(command, capture_output=True, check=True)
        lines = (Path(folder) / "volatility.body").read_text().splitlines()
    return {line.split("|")[1]: int(line.split("|")[8]) for line in lines}


def flows(text):
    """conntrack -L lines -> {tuple: (tcp state, seconds left)}"""
    result = {}
    for line in text.splitlines():
        parts = re.findall(r"(?:src|dst)=(\S+)|(?:sport|dport)=(\d+)", line)
        head = re.match(rf"(tcp|udp)\s+\d+ (\d+) (?:({STATES}) )?", line)
        if head and len(parts) == 8:
            values = [a or int(b) for a, b in parts]  # src dst sport dport, twice
            key = tuple(values[i] for i in (0, 2, 1, 3, 4, 6, 5, 7))
            result[(head[1].upper(), *key)] = (head[3] or "-", int(head[2]))
    return result


def metrics(text):
    """ip tcp_metrics lines -> {(local, remote): age in seconds}"""
    found = re.findall(r"^(\S+) age ([\d.]+)sec.* source (\S+)", text, re.M)
    return {(source, remote): float(age) for remote, age, source in found}


def flow_key(r):
    return (r["Proto"], r["Src"], r["SPort"], r["Dst"], r["DPort"],
            r["Reply src"], r["Reply SPort"], r["Reply dst"], r["Reply DPort"])  # fmt: skip


def between(text, start, end):
    return text.split(start, 1)[1].split(end, 1)[0]


failures = []


def check(ok, what):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        failures.append(what)


def demo(out, isf):
    log = (out / "serial.log").read_text(errors="replace").replace("\r", "")
    truth = between(log, "@@ TRUTH before", "@@ END before")
    epoch = int(re.search(r"epoch (\d+)", truth)[1])
    want_flows, want_metrics = flows(truth), metrics(truth)
    host = int(re.search(r"@@ HOST inode (\d+)", log)[1])
    after = between(log, "@@ TRUTH after", "@@ END after")
    check(len(want_flows) >= 11 and len(want_metrics) >= 3, "the machine printed its truth")
    check(not metrics(after), "after the wipe the machine lists no TCP metrics")
    job = between(log, "@@ JOB inode", "@@ JOB END")
    job_number, job_metrics = int(job.split()[0]), metrics(job)
    with ThreadPoolExecutor(6) as pool:
        run = lambda *a: pool.submit(vol, out / f"{a[0]}.elf", isf, *a[1:])  # noqa: E731
        jobs = [
            run("before", "Conntrack"), run("before", "TcpMetrics"),
            run("after", "Conntrack", "--carve"), run("after", "TcpMetrics", "--carve"),
            run("after", "Peers"), run("after", "Peers", "--carve"),
        ]  # fmt: skip
        body = pool.submit(timeline, out / "before.elf", isf)
        live_f, live_m, wiped_f, wiped_m, plain, carved = (j.result() for j in jobs)
        body = body.result()

    root = [r for r in live_f if r["NetNS"] == host]
    got = {flow_key(r): r for r in root}
    check(set(got) == set(want_flows), f"Conntrack equals conntrack -L ({len(want_flows)} flows)")
    check(all((got[k]["State"] or "-") == v[0] for k, v in want_flows.items() if k in got), "same TCP states")
    armed = {("UDP", "-"): 30, ("TCP", "TIME_WAIT"): 120, ("TCP", "ESTABLISHED"): 432000}
    worst = max(  # the kernel's default timeouts, less the seconds which conntrack -L shows
        abs(epoch - ({"203.0.113.81": 300, "203.0.113.54": 120}.get(k[3]) or armed[k[0], v[0]]) + v[1] - datetime.fromisoformat(got[k]["Last packet"]).timestamp())
        for k, v in want_flows.items()
    ) if set(got) >= set(want_flows) and all(got[k]["Last packet"] for k in want_flows) else 1e9  # fmt: skip
    check(worst < 2.5, f"last-packet times match conntrack's timers (worst difference {worst:.2f} s)")
    mine = {(r["Local"], r["Remote"]): r for r in live_m if r["NetNS"] == host}
    check(set(mine) == set(want_metrics), f"TcpMetrics equals ip tcp_metrics ({len(want_metrics)})")
    worst = max(
        abs(epoch - want_metrics[k] - datetime.fromisoformat(mine[k]["Last used"]).timestamp())
        for k in want_metrics if k in mine
    ) if set(mine) & set(want_metrics) else 1e9  # fmt: skip
    check(worst < 1.5, f"last-used times match the machine's ages (worst difference {worst:.2f} s)")

    said = {
        text: datetime.strptime(re.search(r"at (\S+ \S+) UTC", text)[1], "%Y-%m-%d %H:%M:%S")
        .replace(tzinfo=timezone.utc).timestamp()
        for text in body
    }  # fmt: skip
    timed = [r for r in live_f if r["Last packet"]] + [r for r in live_m if r["Last used"]]
    check(
        len(body) == len(timed) and len(set(body.values())) > 4 and all(abs(body[t] - said[t]) < 1 for t in body),
        f"timeline: {len(body)} events, each with its own time",
    )

    known = set(want_flows)
    job_flow = set(flows(job))
    got = {flow_key(r) for r in wiped_f if r["Record"] == "carved" and r["NetNS"] == host}
    check(known <= got, f"all {len(known)} wiped flows recovered ({len(known & got)})")
    everything = {flow_key(r) for r in wiped_f}
    odd = everything - known - job_flow
    check(not odd, f"no flow that never existed {sorted(odd) or ''}")
    deleted = {(r["Local"], r["Remote"]): r for r in wiped_m if r["Record"] == "carved"}
    check(set(want_metrics) <= set(deleted), f"all {len(want_metrics)} wiped metrics recovered")
    odd = set(deleted) - set(want_metrics) - set(job_metrics)
    check(not odd, f"no TCP metric that never existed {sorted(odd) or ''}")

    # Which of the container's two records is overwritten first is chance: one must be left
    peer = {remote for _, remote in job_metrics}
    metric = {(r["Local"], r["Remote"]) for r in wiped_m if r["NetNS"] == job_number} == set(job_metrics)
    flow = {flow_key(r) for r in wiped_f if r["NetNS"] == job_number} == job_flow
    check(metric or flow, f"removed container: its peer (TCP metrics {metric}, flow {flow})")
    remotes = {"203.0.113.10", "198.51.100.7", "203.0.113.80", "2001:db8:bad::7", "203.0.113.53"}
    rows = {r["Remote"]: r for r in plain if r["NetNS"] == host}
    check(not remotes & set(rows), "Peers without --carve sees none of the closed peers after the wipe")
    check(rows.get("203.0.113.99", {}).get("Open socket") == "yes", "Peers: the open socket is found")
    gone = {r["Remote"] for r in carved if r["NetNS state"] == "gone"}
    own = set() if metric else {local for local, _ in job_metrics}  # only the metric tells it
    check(gone == peer | own, "Peers: the removed container's peer")
    rows = {r["Remote"]: r for r in carved if r["NetNS"] == host}
    check(remotes <= set(rows), "Peers --carve brings all of them back")
    check(all(rows[a]["Open socket"] == "no" for a in remotes if a in rows), "and has no socket for them")


def stress(out, isf):
    log = (out / "serial.log").read_text(errors="replace").replace("\r", "")
    want_flows = set(flows(between(log, "@@ TRUTH flows", "@@ TRUTH metrics")))
    want_metrics = set(metrics(between(log, "@@ TRUTH metrics", "@@ TRUTH end")))
    want_hosts = {k[3] for k in want_flows}
    steps = [s for s in re.findall(r"@@ STEP (\w+)", log) if (out / f"{s}.elf").exists()]
    if "full" in steps:
        steps.remove("full")
        live = {flow_key(r) for r in vol(out / "full.elf", isf, "Conntrack")}
        check(want_flows <= live, f"a crowded table is read completely ({len(want_flows & live)} flows)")
    burst = [ipaddress.ip_network(n) for n in ("100.64.0.0/16", "192.0.2.0/24")]
    with ThreadPoolExecutor(5) as pool:
        both = {
            s: [pool.submit(vol, out / f"{s}.elf", isf, p, "--carve") for p in ("Conntrack", "TcpMetrics")]
            for s in steps
        }
        print(f"truth: {len(want_flows)} flows, {len(want_metrics)} metrics, {len(want_hosts)} hosts")
        print("step          flows  metrics  hosts  records that never existed")
        for step in steps:
            f, m = (j.result() for j in both[step])
            f = {flow_key(r) for r in f if r["Record"] == "carved"}
            m = {(r["Local"], r["Remote"]) for r in m if r["Record"] == "carved"}
            hosts = want_hosts & ({k[3] for k in f} | {k[1] for k in m})
            ends = [a for k in f for a in (k[1], k[3])] + [a for k in m for a in k]
            false = [a for a in ends if not any(ipaddress.ip_address(a) in n for n in burst)]
            print(
                f"{step:<12} {len(f & want_flows) / len(want_flows):6.1%} {len(m & want_metrics) / max(1, len(want_metrics)):7.1%}"
                f" {len(hosts) / len(want_hosts):7.1%}  {len(false)}"
            )
            check(not false, f"{step}: no false record")


if __name__ == "__main__":
    {"demo": demo, "stress": stress}[sys.argv[1]](Path(sys.argv[2]).expanduser(), sys.argv[3])
    print(f"\n{len(failures)} failure(s)")
    sys.exit(bool(failures))
