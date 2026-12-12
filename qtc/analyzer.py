"""Turn traceprinter text into a short list of findings an AI (or a person) can act on.

The parser is deliberately tolerant: it reads the fields it understands
(CPU, timestamp, event class/name, pid, tid, name) and ignores everything else,
so a malformed or hostile trace can only produce fewer findings, never code execution.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Iterable

_HDR_CPS = re.compile(r"TRACE_CYCLES_PER_SEC::\s*(\d+)")
_CONT = re.compile(r"^\s+([a-z_]+):(\S.*)$")
_LINE = re.compile(
    r"t:(?P<t>0x[0-9a-fA-F]+|\d+(?:\.\d+)*(?:us|ms|s)?)\s+"
    r"CPU:(?P<cpu>\d+)\s+(?P<cls>[A-Z_]+)\s*:(?P<ev>[A-Za-z_0-9/]+)(?P<rest>.*)$"
)
_FIELD = re.compile(r"(\w+):(0x[0-9a-fA-F]+|[^\s]+)")

MAX_LINES = 2_000_000


@dataclass
class ThreadStats:
    pid: int
    tid: int
    name: str = "?"
    cpu_seconds: float = 0.0
    switches_in: int = 0
    kernel_calls: Counter[str] = field(default_factory=Counter)


@dataclass
class Report:
    duration_s: float
    events: int
    threads: list[ThreadStats]
    interrupts: dict[str, float]
    findings: list[str]
    skipped_lines: int

    def as_text(self, top: int = 8) -> str:
        out: list[str] = [
            f"Trace length: {self.duration_s:.3f} s, events parsed: {self.events}, "
            f"lines ignored: {self.skipped_lines}",
            "",
            "Top threads by CPU time:",
        ]
        busy = sorted(self.threads, key=lambda t: t.cpu_seconds, reverse=True)[:top]
        for t in busy:
            share = 100.0 * t.cpu_seconds / self.duration_s if self.duration_s else 0.0
            calls = sum(t.kernel_calls.values())
            out.append(
                f"  pid {t.pid} tid {t.tid} ({t.name}): {t.cpu_seconds*1000:.1f} ms CPU "
                f"({share:.1f}% of one CPU), {t.switches_in} context switches, {calls} kernel calls"
            )
        if self.interrupts:
            out.append("")
            out.append("Time spent in interrupt handlers:")
            for vec, sec in sorted(self.interrupts.items(), key=lambda kv: kv[1], reverse=True)[:top]:
                out.append(f"  vector {vec}: {sec*1000:.2f} ms")
        out.append("")
        out.append("Findings:" if self.findings else "Findings: none above thresholds.")
        out.extend(f"  - {f}" for f in self.findings)
        return "\n".join(out)


def _to_seconds(raw: str, cycles_per_sec: int | None) -> float | None:
    if raw.startswith("0x"):
        if not cycles_per_sec:
            return None
        return int(raw, 16) / cycles_per_sec
    unit = 1.0
    for suffix, mult in (("us", 1e-6), ("ms", 1e-3), ("s", 1.0)):
        if raw.endswith(suffix):
            raw, unit = raw[: -len(suffix)], mult
            break
    parts = raw.split(".")
    if len(parts) == 3 and unit == 1e-6:  # QNX 8.0 style  s.mmm.uuu us
        s, ms, us = (int(p) for p in parts)
        return s + ms / 1e3 + us / 1e6
    try:
        return float(raw) * unit
    except ValueError:
        return None


def analyze(lines: Iterable[str], cpu_hog_share: float = 0.5, msg_rate_hz: float = 5_000.0,
            switch_rate_hz: float = 2_000.0) -> Report:
    cps: int | None = None
    threads: dict[tuple[int, int], ThreadStats] = {}
    names: dict[int, str] = {}
    running: dict[int, tuple[tuple[int, int], float]] = {}
    int_open: dict[tuple[int, str], float] = {}
    interrupts: dict[str, float] = defaultdict(float)
    first_t: float | None = None
    last_t = 0.0
    events = skipped = 0
    pending: dict[str, str] | None = None

    def th(key: tuple[int, int]) -> ThreadStats:
        if key not in threads:
            threads[key] = ThreadStats(pid=key[0], tid=key[1])
        return threads[key]

    for n, line in enumerate(lines):
        if n >= MAX_LINES:
            break
        if cps is None:
            m = _HDR_CPS.search(line)
            if m:
                cps = int(m.group(1))
                continue
        m = _LINE.search(line)
        if not m:
            # QNX 8.0 traceprinter prints PROCESS name events over several indented lines
            c = _CONT.match(line)
            if c is not None and pending is not None:
                pending[c.group(1)] = c.group(2).strip()
                if "pid" in pending and "name" in pending:
                    try:
                        names[int(pending["pid"], 0)] = pending["name"][-40:]
                    except ValueError:
                        pass
                    pending = None
                continue
            skipped += 1
            continue
        pending = None
        t = _to_seconds(m.group("t"), cps)
        if t is None:
            skipped += 1
            continue
        events += 1
        first_t = t if first_t is None else first_t
        last_t = max(last_t, t)
        cpu = int(m.group("cpu"))
        cls, ev = m.group("cls"), m.group("ev")
        f = dict(_FIELD.findall(m.group("rest")))

        if cls == "PROCESS" and ev == "PROCCREATE_NAME" and "pid" not in f:
            pending = {}
        elif cls == "PROCESS" and "NAME" in ev and "pid" in f:
            try:
                names[int(f["pid"], 0)] = f.get("name", "?")[-40:]
            except ValueError:
                pass
        elif cls == "THREAD" and ev.startswith("THRUNNING") and "pid" in f and "tid" in f:
            try:
                key = (int(f["pid"], 0), int(f["tid"], 0))
            except ValueError:
                continue
            prev = running.get(cpu)
            if prev:
                th(prev[0]).cpu_seconds += max(0.0, t - prev[1])
            th(key).switches_in += 1
            running[cpu] = (key, t)
        elif cls == "KER_CALL":
            cur = running.get(cpu)
            if cur:
                th(cur[0]).kernel_calls[ev.split("/")[0]] += 1
        elif cls == "INT_ENTR":
            int_open[(cpu, ev)] = t
        elif cls == "INT_EXIT":
            start = int_open.pop((cpu, ev), None)
            if start is not None:
                interrupts[ev] += max(0.0, t - start)

    for cpu, (key, start) in running.items():
        th(key).cpu_seconds += max(0.0, last_t - start)
    for t_stats in threads.values():
        t_stats.name = names.get(t_stats.pid, "?")

    duration = (last_t - first_t) if first_t is not None else 0.0
    findings: list[str] = []
    if duration > 0:
        for t_stats in threads.values():
            share = t_stats.cpu_seconds / duration
            if share >= cpu_hog_share and t_stats.pid != 1:
                findings.append(
                    f"CPU hog: pid {t_stats.pid} tid {t_stats.tid} ({t_stats.name}) used "
                    f"{share*100:.0f}% of one CPU for the whole trace."
                )
            for call, count in t_stats.kernel_calls.items():
                rate = count / duration
                if call.startswith("MSG_SEND") and rate >= msg_rate_hz:
                    findings.append(
                        f"Chatty IPC: pid {t_stats.pid} tid {t_stats.tid} ({t_stats.name}) made "
                        f"{rate:,.0f} {call} calls/s - consider batching data into fewer messages."
                    )
            sw = t_stats.switches_in / duration
            if sw >= switch_rate_hz:
                findings.append(
                    f"Context-switch storm: pid {t_stats.pid} tid {t_stats.tid} ({t_stats.name}) "
                    f"was scheduled {sw:,.0f} times/s - check for busy waiting or tiny sleeps."
                )
        for vec, sec in interrupts.items():
            if sec / duration >= 0.10:
                findings.append(f"Interrupt load: vector {vec} took {sec/duration*100:.0f}% of a CPU.")

    return Report(duration, events, list(threads.values()), dict(interrupts), findings, skipped)
