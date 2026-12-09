"""Readers for Suricata eve.json and Zeek JSON logs (LogAscii::use_json=T)."""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

HOME = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
SECRET_KEYS = {"password", "authorization"}


def is_internal(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in HOME)


def scrub(record: dict) -> dict:
    """Drop secret-bearing fields wherever they appear (reports must never show credentials)."""
    return {k: (scrub(v) if isinstance(v, dict) else v) for k, v in record.items() if k.lower() not in SECRET_KEYS}


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(scrub(json.loads(line)))
    return out


def eve_time(ts: str) -> float:
    # 2026-12-09T09:05:00.123456+0000
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class Evidence:
    suricata: list[dict] = field(default_factory=list)       # all eve events
    zeek: dict[str, list[dict]] = field(default_factory=dict)  # log name -> records

    @property
    def alerts(self) -> list[dict]:
        return [e for e in self.suricata if e.get("event_type") == "alert"]

    def z(self, name: str) -> list[dict]:
        return self.zeek.get(name, [])


def load(suricata_dir: Path, zeek_dir: Path) -> Evidence:
    ev = Evidence(suricata=read_jsonl(Path(suricata_dir) / "eve.json"))
    for p in sorted(Path(zeek_dir).glob("*.log")):
        ev.zeek[p.stem] = read_jsonl(p)
    if not ev.suricata and not ev.zeek:
        raise FileNotFoundError(f"no eve.json in {suricata_dir} and no Zeek logs in {zeek_dir}")
    return ev
