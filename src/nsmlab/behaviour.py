"""Behaviour detections over Zeek logs. Each returns Finding objects with the Zeek uids behind them."""
from __future__ import annotations

import math
import statistics
from collections import defaultdict
from dataclasses import dataclass, field

from .logs import Evidence, is_internal


@dataclass
class Finding:
    scenario: str
    title: str
    technique: str
    src: str
    dst: str
    first: float
    last: float
    detail: str
    uids: list[str] = field(default_factory=list)
    metrics: dict = field(default_factory=dict)


def port_scan(ev: Evidence, min_ports: int = 50, window: float = 60.0) -> list[Finding]:
    """Many distinct destination ports from one source to one host, mostly unanswered/rejected, within a window."""
    by_pair = defaultdict(list)
    for c in ev.z("conn"):
        if c.get("proto") == "tcp":
            by_pair[(c["id.orig_h"], c["id.resp_h"])].append(c)
    out = []
    for (src, dst), conns in by_pair.items():
        conns.sort(key=lambda c: c["ts"])
        failed = [c for c in conns if c.get("conn_state") in ("S0", "REJ", "RSTOS0", "RSTO", "RSTR", "SH")]
        ports = {c["id.resp_p"] for c in failed}
        if len(ports) < min_ports:
            continue
        span = failed[-1]["ts"] - failed[0]["ts"]
        if span > window:
            continue
        open_ports = sorted({c["id.resp_p"] for c in conns if "S" in c.get("history", "") and "h" in c.get("history", "")})
        out.append(Finding("S1", "Port scan", "T1046", src, dst, failed[0]["ts"], failed[-1]["ts"],
                           f"{len(ports)} ports probed in {span:.1f}s; answered SYN-ACK: {open_ports}",
                           [c["uid"] for c in failed][:20], {"ports": len(ports), "seconds": round(span, 1), "open": open_ports}))
    return out


def beaconing(ev: Evidence, min_conns: int = 8, max_cv: float = 0.15, min_interval: float = 10.0) -> list[Finding]:
    """Regular check-ins to the same external host:port (low coefficient of variation of the intervals)."""
    groups = defaultdict(list)
    for c in ev.z("conn"):
        if c.get("proto") == "tcp" and not is_internal(c["id.resp_h"]):
            groups[(c["id.orig_h"], c["id.resp_h"], c["id.resp_p"])].append(c)
    out = []
    for (src, dst, port), conns in groups.items():
        if len(conns) < min_conns:
            continue
        ts = sorted(c["ts"] for c in conns)
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        mean = statistics.mean(gaps)
        cv = statistics.pstdev(gaps) / mean if mean else math.inf
        if mean >= min_interval and cv <= max_cv:
            out.append(Finding("S2", "Beaconing to external host", "T1071.001", src, f"{dst}:{port}", ts[0], ts[-1],
                               f"{len(conns)} connections, mean interval {mean:.1f}s, CV {cv:.3f}",
                               [c["uid"] for c in conns][:20], {"connections": len(conns), "mean_interval": round(mean, 1), "cv": round(cv, 3)}))
    return out


def shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = defaultdict(int)
    for ch in s:
        counts[ch] += 1
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def dns_tunnel(ev: Evidence, min_label: int = 40, min_queries: int = 10) -> list[Finding]:
    """Many queries with long, high-entropy first labels to one parent domain from one source."""
    groups = defaultdict(list)
    for d in ev.z("dns"):
        q = d.get("query") or ""
        labels = q.split(".")
        if len(labels) >= 3 and len(labels[0]) >= min_label:
            groups[(d["id.orig_h"], ".".join(labels[-2:]))].append(d)
    out = []
    for (src, parent), qs in groups.items():
        if len(qs) < min_queries:
            continue
        ent = statistics.mean(shannon(q["query"].split(".")[0]) for q in qs)
        chars = sum(len(q["query"].split(".")[0]) for q in qs)
        out.append(Finding("S3", "DNS tunnelling", "T1071.004", src, parent, qs[0]["ts"], qs[-1]["ts"],
                           f"{len(qs)} queries, first-label entropy {ent:.2f} bits/char, ~{chars * 5 // 8} bytes encoded (base32)",
                           [q["uid"] for q in qs][:20], {"queries": len(qs), "entropy": round(ent, 2), "qtypes": sorted({q.get('qtype_name', '?') for q in qs})}))
    return out


def cleartext_auth(ev: Evidence) -> list[Finding]:
    """HTTP requests carrying a username (Zeek parses Basic auth) on unencrypted HTTP. Usernames only, never passwords."""
    out = []
    for h in ev.z("http"):
        user = h.get("username")
        if user and user != "-":
            out.append(Finding("S4", "Credentials over cleartext HTTP", "T1552", h["id.orig_h"], f"{h['id.resp_h']}:{h['id.resp_p']}",
                               h["ts"], h["ts"], f"user '{user}' sent HTTP Basic credentials to {h.get('host', '?')}{h.get('uri', '')}",
                               [h["uid"]], {"username": user}))
    return out


def large_upload(ev: Evidence, min_bytes: int = 1_000_000) -> list[Finding]:
    """Internal host sends more than min_bytes to an external address in one connection."""
    out = []
    for c in ev.z("conn"):
        sent = c.get("orig_bytes") or 0
        if sent >= min_bytes and is_internal(c["id.orig_h"]) and not is_internal(c["id.resp_h"]):
            out.append(Finding("S5", "Large upload to external host", "T1048", c["id.orig_h"], f"{c['id.resp_h']}:{c['id.resp_p']}",
                               c["ts"], c["ts"] + (c.get("duration") or 0), f"{sent / 1_048_576:.1f} MiB sent, {c.get('resp_bytes', 0)} B received, service {c.get('service', '-')}",
                               [c["uid"]], {"bytes_out": sent}))
    return out


def run_all(ev: Evidence) -> list[Finding]:
    return sorted(port_scan(ev) + beaconing(ev) + dns_tunnel(ev) + cleartext_auth(ev) + large_upload(ev), key=lambda f: f.first)
