#!/usr/bin/env python3
"""Turns the consoles of load-test.sh into a Markdown table, one row per phase."""

import re
import sys

CLOCK_TICKS = 100
# Ramp-up and the last partial second would understate the rates.
SKIP_START, SKIP_END = 2.0, 1.0


def fields(line):
    return dict(re.findall(r"(\w+)=(\S+)", line))


def read(target_log, attacker_log):
    samples, phases, results, probes, notes = [], {}, {}, {}, {}
    # Console noise from the guest can precede a marker on its line.
    for line in open(target_log, errors="replace"):
        found = re.search(r"SAMPLE (.*)", line)
        if found:
            samples.append({key: float(value) for key, value in fields(found.group(1)).items()})
    for line in open(attacker_log, errors="replace"):
        found = re.search(r"(PHASE|RESULT|PROBE|NOTE) (\S+) (.*)", line)
        if not found:
            continue
        kind, name, rest = found.groups()
        if kind == "PHASE":
            moment, at = rest.split()[:2]
            phases.setdefault(name, {})[moment] = float(at)
        elif kind == "RESULT":
            results[name] = rest
        elif kind == "NOTE":
            notes.setdefault(name, []).append(rest.strip())
        else:
            probes[name] = fields(rest)
    return samples, phases, results, probes, notes


def client_result(result, seconds):
    if not result:
        return ""
    # hping3 spells it "tramitted".
    sent = re.search(r"(\d+) packets tra", result)
    if sent:
        return f"{int(sent.group(1)) / seconds:,.0f} packets/s sent"
    values = fields(result)
    statuses = ", ".join(
        f"{key[1:]}: {int(value):,}" for key, value in values.items() if re.fullmatch(r"s\d+", key)
    )
    unit = "handshakes/s" if "s0" in values else "req/s"
    return (
        f"{float(values['per_second']):,.0f} {unit}, p50 {values['p50_ms']} ms, "
        f"p99 {values['p99_ms']} ms, errors {int(values['errors']):,} ({statuses})"
    ).replace("(0: ", "(")


def probe_result(probe):
    if not probe:
        return ""
    ok = int(probe.get("s200", 0))
    tried = int(probe["answered"]) + int(probe["errors"])
    return f"{ok}/{tried} ok, p50 {probe['p50_ms']} ms"


def counters(first, last, seconds, span_samples, notes):
    """What Stage 7 adds: the SYN proxy's replies, origin requests behind the cache, and notes."""
    out = []
    synacks = (last.get("synacks", 0) - first.get("synacks", 0)) / seconds
    budget = (last.get("budget", 0) - first.get("budget", 0)) / seconds
    if synacks or budget:
        out.append(f"SYN proxy: {synacks:,.0f} SYN-ACKs/s, {budget:,.0f} over budget/s")
    origin = span_samples[-1].get("origin", 0) - span_samples[0].get("origin", 0)
    if origin:
        out.append(f"{origin:,.0f} origin request{'' if origin == 1 else 's'}")
    return "; ".join(out + notes)


def main():
    samples, phases, results, probes, notes = read(sys.argv[1], sys.argv[2])
    cpus = None
    print(
        "| Phase | Attacker | Packets in/s | XDP drops/s | Target CPU | softirq "
        "| L7 CPU | L7 RSS | Bans | Probe | Stage 7 |"
    )
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for name, span in phases.items():
        if "start" not in span or "end" not in span:
            continue
        window = [
            s for s in samples if span["start"] + SKIP_START <= s["t"] <= span["end"] - SKIP_END
        ]
        if len(window) < 2:
            continue
        first, last = window[0], window[-1]
        seconds = last["t"] - first["t"]
        total = last["total"] - first["total"]
        cpus = cpus or round(total / seconds / CLOCK_TICKS)
        row = [
            name,
            client_result(results.get(name), span["end"] - span["start"]),
            f"{(last['rx'] - first['rx']) / seconds:,.0f}",
            f"{(last['drops'] - first['drops']) / seconds:,.0f}",
            f"{100 * (last['busy'] - first['busy']) / total:.0f}%",
            f"{100 * (last['softirq'] - first['softirq']) / total:.0f}%",
            f"{100 * (last['l7'] - first['l7']) / CLOCK_TICKS / seconds:.0f}%",
            f"{max(s['rss_kb'] for s in window) / 1024:.0f} MB",
            f"{int(max(s['bans'] for s in window)):,}",
            probe_result(probes.get(name)),
            counters(
                first,
                last,
                seconds,
                # From the last sample before the phase, since a miss lands in its first instant.
                [s for s in samples if s["t"] <= span["start"]][-1:]
                + [s for s in samples if span["start"] < s["t"] <= span["end"]],
                notes.get(name, []),
            ),
        ]
        print("| " + " | ".join(row) + " |")
    if cpus:
        print(
            f"\nTarget CPU and softirq are shares of all {cpus} vCPUs; L7 CPU is a share of one."
        )


if __name__ == "__main__":
    main()
