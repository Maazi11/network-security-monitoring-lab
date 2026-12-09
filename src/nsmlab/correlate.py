"""Turn behaviour findings + Suricata alerts + Zeek notices into prioritised incidents."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .behaviour import Finding, run_all
from .logs import Evidence, eve_time, is_internal

BASE = {"S1": 2, "S2": 3, "S3": 3, "S4": 2, "S5": 3}          # 1 low .. 4 critical
NAMES = {1: "low", 2: "medium", 3: "high", 4: "critical"}
WINDOW = 120.0
NOTICE_SCENARIO = {"NSMLab::DNS_Tunnel_Suspected": "S3", "NSMLab::Cleartext_HTTP_Basic_Auth": "S4"}


@dataclass
class Incident:
    id: str
    finding: Finding
    alerts: list[dict] = field(default_factory=list)
    notices: list[dict] = field(default_factory=list)
    level: int = 2
    sources: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def severity(self) -> str:
        return NAMES[self.level]


def _dst_host(dst: str) -> str:
    return dst.split(":")[0]


def _matches_alert(f: Finding, a: dict) -> bool:
    if a.get("src_ip") != f.src:
        return False
    t = eve_time(a["timestamp"])
    if not (f.first - WINDOW <= t <= f.last + WINDOW):
        return False
    if f.scenario == "S3":            # DNS: alert goes to the resolver, finding names the tunnelled domain
        return a.get("app_proto") == "dns" or a.get("dest_port") == 53
    return a.get("dest_ip") == _dst_host(f.dst)


def correlate(ev: Evidence, findings: list[Finding] | None = None) -> tuple[list[Incident], list[dict]]:
    findings = run_all(ev) if findings is None else findings
    incidents, used = [], set()
    for n, f in enumerate(findings, 1):
        inc = Incident(f"INC-{n:03d}", f, level=BASE.get(f.scenario, 2), sources=["zeek-behaviour"])
        for i, a in enumerate(ev.alerts):
            if _matches_alert(f, a):
                inc.alerts.append(a)
                used.add(i)
        inc.notices = [x for x in ev.z("notice") if x.get("src") == f.src and NOTICE_SCENARIO.get(x.get("note")) == f.scenario
                       and f.first - WINDOW <= x["ts"] <= f.last + WINDOW]
        if inc.alerts:
            inc.sources.append("suricata")
        if inc.notices:
            inc.sources.append("zeek-notice")
        if len(inc.sources) >= 2:
            inc.reasons.append(f"confirmed by {len(inc.sources)} independent sources")
        incidents.append(inc)
    # host-level escalation: several stages on one internal host = likely compromise, raise everything on it
    stages = defaultdict(set)
    for inc in incidents:
        if is_internal(inc.finding.src):
            stages[inc.finding.src].add(inc.finding.scenario)
    for inc in incidents:
        s = stages[inc.finding.src]
        if {"S2", "S5"} <= s or ({"S2", "S3"} <= s):
            inc.level = min(4, inc.level + 1)
            inc.reasons.append(f"same host also shows {', '.join(sorted(s - {inc.finding.scenario}))} (C2 + exfiltration chain)")
    unmatched = [a for i, a in enumerate(ev.alerts) if i not in used]
    incidents.sort(key=lambda i: (-i.level, i.finding.first))
    for n, inc in enumerate(incidents, 1):
        inc.id = f"INC-{n:03d}"
    return incidents, unmatched


def classify_traffic(ev: Evidence) -> list[dict]:
    """Connections and bytes per Zeek service label (traffic classification)."""
    agg = defaultdict(lambda: {"connections": 0, "bytes": 0, "internal_only": 0})
    for c in ev.z("conn"):
        svc = c.get("service") or f"unknown/{c.get('proto')}"
        a = agg[svc]
        a["connections"] += 1
        a["bytes"] += (c.get("orig_bytes") or 0) + (c.get("resp_bytes") or 0)
        a["internal_only"] += is_internal(c["id.resp_h"])
    return sorted(({"service": k, **v} for k, v in agg.items()), key=lambda r: -r["connections"])


def alert_summary(ev: Evidence) -> list[tuple[str, int]]:
    return Counter(a["alert"]["signature"] for a in ev.alerts).most_common()
