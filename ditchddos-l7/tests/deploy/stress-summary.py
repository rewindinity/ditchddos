#!/usr/bin/env python3
"""Per-phase table and the acceptance criteria of stress-test.sh, from target.log and attacker.log.

Exits 1 when a criterion fails, so the run can gate a release (plan.md S12)."""
import re
import sys

TICKS = 100


def fields(text):
    return dict(re.findall(r"(\w+)=(\S+)", text))


def num(value, default=0.0):
    try:
        return float(value.split("/")[0])
    except (ValueError, AttributeError):
        return default


samples, phases, results, probes, notes, notifies, finals = [], {}, {}, {}, [], [], []
for line in open(sys.argv[1], errors="replace"):
    found = re.search(r"SAMPLE (.*)", line)
    if found:
        sample = fields(found.group(1))
        sample["tcp_inuse"], _, sample["tcp_tw"] = sample.get("tcp", "0/0").partition("/")
        samples.append({key: num(value) for key, value in sample.items()})
        continue
    found = re.search(r"((?:FINAL|JOURNAL_TOP|JOURNAL_ATTACK|KERNEL|METRIC|REPORTS|NOTE|XDPSTATUS) .*)", line)
    if found:
        finals.append(found.group(1))
order = []
for line in open(sys.argv[2], errors="replace"):
    found = re.search(r"(PHASE|RESULT|PROBE|NOTE|NOTIFY) (\S+) (.*)", line)
    if not found:
        continue
    kind, name, rest = found.groups()
    if kind == "PHASE":
        moment, at = rest.split()[:2]
        phases.setdefault(name, {})[moment] = float(at)
        if name not in order:
            order.append(name)
    elif kind == "RESULT":
        results.setdefault(name, []).append(rest)
    elif kind == "PROBE":
        probe, _, rest = rest.partition(" ")
        probes.setdefault(name, {})[probe] = fields(rest)
    elif kind == "NOTE":
        notes.append(f"{name}: {rest}")
    else:
        notifies.append(f"{name} {rest}")


def window(start, end):
    return [s for s in samples if start + 2 <= s["t"] <= end - 1]


def rate(chunk, key):
    if len(chunk) < 2:
        return 0.0
    return (chunk[-1][key] - chunk[0][key]) / (chunk[-1]["t"] - chunk[0]["t"])


def probe_text(probe):
    if not probe:
        return "-"
    statuses = {k: int(v) for k, v in probe.items() if re.fullmatch(r"s\d+", k)}
    answered = sum(statuses.values())
    ok = statuses.get("s200", 0)
    errors = int(probe.get("errors", 0))
    total = answered + errors
    return f"{ok}/{total} ok p99 {probe.get('p99_ms', '?')}ms" + (
        "" if ok == total else " " + ",".join(f"{k[1:]}:{v}" for k, v in statuses.items() if k != "s200")
        + (f",err:{errors}" if errors else ""))


print("| phase | attack result | rx pps | xdp drop pps | CPU busy | L7 CPU | RSS MB | fds | conns | bans end | UA | origin req/s | probe http | probe https | probe h3 |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for name in order:
    bounds = phases[name]
    chunk = window(bounds.get("start", 0), bounds.get("end", 0))
    if len(chunk) < 2:
        continue
    dt = chunk[-1]["t"] - chunk[0]["t"]
    total = chunk[-1]["total"] - chunk[0]["total"]
    busy = (chunk[-1]["busy"] - chunk[0]["busy"]) / total * 100 if total else 0
    cpus = total / dt / TICKS if dt else 1
    l7 = (chunk[-1]["l7"] - chunk[0]["l7"]) / dt / TICKS * 100 if dt else 0
    res = []
    for text in results.get(name, []) + [r for k, v in results.items() if k.startswith(name + "-") for r in v]:
        f = fields(text)
        if "packets" in text and "tra" in text:
            sent = re.search(r"(\d+) packets tra", text)
            res.append(f"{int(sent.group(1)) / (dt + 3):,.0f} pkt/s sent")
        elif f:
            statuses = ",".join(f"{k[1:]}:{v}" for k, v in f.items() if re.fullmatch(r"s\d+", k))
            extra = ""
            if num(f.get("frames", 0)):
                extra = f" frames/s {num(f['frames_per_s']):,.0f} per-conn {f['frames_per_conn_p50']} goaway {f['goaway']}"
            if num(f.get("closed", 0)) or name.startswith(("slow", "idle")):
                extra += f" open_peak {f.get('open_peak')} closed {f.get('closed')} life p50 {f.get('life_p50_ms')}ms"
            res.append(f"{num(f.get('per_second')):,.0f}/s p99 {f.get('p99_ms')}ms conn {f.get('connects')} err {f.get('errors')} [{statuses}]{extra}")
    print(f"| {name} | {'; '.join(res) or '-'} | {rate(chunk, 'rx'):,.0f} | {rate(chunk, 'drops'):,.0f} "
          f"| {busy:.0f}% of {cpus:.0f} | {l7:.0f}% | {max(s['rss_kb'] for s in chunk) / 1024:.0f} "
          f"| {max(s['fds'] for s in chunk):.0f} | {max(s['conns'] for s in chunk):.0f} | {chunk[-1]['bans']:.0f} "
          f"| {chunk[-1]['ua']:.0f} | {rate(chunk, 'origin'):,.0f} "
          f"| {probe_text(probes.get(name, {}).get('http'))} | {probe_text(probes.get(name, {}).get('https'))} "
          f"| {probe_text(probes.get(name, {}).get('h3'))} |")

print("\n## Notes\n")
for line in notes:
    print("-", line)
print("\n## Notifications\n")
for line in notifies:
    print("-", line[:400])
print("\n## Target final\n")
for line in finals:
    print("   ", line[:300])
if samples:
    rss = [s["rss_kb"] for s in samples if s["rss_kb"]]
    print(f"\nRSS min {min(rss) / 1024:.0f} MB, max {max(rss) / 1024:.0f} MB, last {rss[-1] / 1024:.0f} MB;"
          f" pids seen {sorted({int(s['pid']) for s in samples})}")


# Acceptance criteria. Each prints one CHECK line; any FAIL fails the run.
L3_PHASES = {"ack-flood", "rst-flood", "xmas-flood", "icmp-flood", "fragment-flood", "syn-closed-port",
             "udp-one-source-ports", "ack-one-source", "multi-vector"}
# The longest a slow or idle connection may live: its limit plus 5 seconds.
LIFETIME_MS = {"slowloris": 15000, "idle-tls": 15000, "idle-tcp-one-source": 15000,
               "slow-body": 15000, "slow-read": 45000}
DROPPED_FLOODS = ("icmp-flood", "xmas-flood")
START_AFTER_SECS = 10
checks = []


def check(name, ok, detail):
    checks.append(ok)
    print(f"CHECK {'PASS' if ok else 'FAIL'} {name}: {detail}")


print("\n## Acceptance\n")
for name in order:
    if name in L3_PHASES:
        continue
    ok = total = 0
    for probe in probes.get(name, {}).values():
        statuses = {k: int(v) for k, v in probe.items() if re.fullmatch(r"s\d+", k)}
        ok += statuses.get("s200", 0)
        total += sum(statuses.values()) + int(probe.get("errors", 0))
    if total:
        check(f"probes {name}", ok >= 0.99 * total, f"{ok}/{total} ok")

for name, limit in LIFETIME_MS.items():
    for text in results.get(name, []):
        f = fields(text)
        if "life_p99_ms" not in f:
            continue
        life, closed = num(f["life_p99_ms"]), int(num(f.get("closed", 0)))
        check(f"{name} closed in time", closed > 0 and life <= limit,
              f"{closed} closed by the target, p99 lifetime {life:.0f} ms against {limit} ms")

bounds = phases.get("botnet-cache-bust")
if bounds and "start" in bounds:
    chunk = [s for s in samples if bounds["start"] <= s["t"] <= bounds.get("end", 1e18)]
    on = next((s["t"] for s in chunk if s.get("ua_shop", 0) > 0), None)
    within = START_AFTER_SECS + 5
    check("botnet switches Under Attack on for shop.test",
          on is not None and on - bounds["start"] <= within,
          "never" if on is None else f"after {on - bounds['start']:.0f} s, limit {within} s")
    if on is not None:
        before = [s for s in chunk if s["t"] <= on]
        after = [s for s in chunk if s["t"] >= on + 5]
        check("origin rate falls once Under Attack is on", rate(after, "origin") < rate(before, "origin"),
              f"{rate(before, 'origin'):,.0f} req/s before, {rate(after, 'origin'):,.0f} after")

for name in DROPPED_FLOODS:
    bounds = phases.get(name)
    if not bounds:
        continue
    chunk = window(bounds.get("start", 0), bounds.get("end", 0))
    rx, dropped = rate(chunk, "rx"), rate(chunk, "drops")
    check(f"{name} dropped by XDP", rx > 0 and dropped >= 0.95 * rx,
          f"{dropped:,.0f} of {rx:,.0f} pps dropped")

final = " ".join(finals)
restarts = re.search(r"restarts=(\d+)", final)
panics = re.search(r"panics=(\d+)", final)
check("the target never restarted on its own", restarts is not None and restarts.group(1) == "0",
      restarts.group(0) if restarts else "no report")
check("no panic in the journal", panics is not None and panics.group(1) == "0",
      panics.group(0) if panics else "no report")
check("check-config accepted the target's configuration", "check_config=ok" in final,
      re.search(r"check_config=\S+", final).group(0) if "check_config=" in final else "no report")

idle_bounds, after_bounds = phases.get("idle"), phases.get("quic-handshake-flood")
if idle_bounds and after_bounds and "end" in after_bounds:
    idle_rss = max((s["rss_kb"] for s in window(idle_bounds["start"], idle_bounds["end"])), default=0)
    later = [s for s in samples if s["t"] >= after_bounds["end"] + 60 and s["rss_kb"]]
    if idle_rss and later:
        check("RSS returns after the HTTP/2 and HTTP/3 floods", later[0]["rss_kb"] <= 2 * idle_rss,
              f"{later[0]['rss_kb'] / 1024:.0f} MB 60 s after, {idle_rss / 1024:.0f} MB idle")

failed = checks.count(False)
print(f"\n{len(checks) - failed} of {len(checks)} criteria passed")
sys.exit(1 if failed else 0)
