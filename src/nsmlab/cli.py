"""nsmlab analyze --suricata DIR --zeek DIR --out DIR   |   nsmlab check REPORT EXPECTED"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .correlate import correlate
from .logs import load
from .report import build, to_html, to_json, to_markdown


def _versions(args) -> dict:
    meta = {"capture": args.capture}
    for key, path in (("suricata_version", args.suricata / "version.txt"), ("zeek_version", args.zeek / "version.txt")):
        if path.exists():
            meta[key] = path.read_text().strip().split()[-1]
    return meta


def check(report: Path, expected: Path) -> list[str]:
    """Return problems: expected scenarios missing, or not confirmed by the expected sources."""
    data = json.loads(report.read_text())
    exp = json.loads(expected.read_text())
    problems = []
    for e in exp["incidents"]:
        hits = [i for i in data["incidents"] if i["scenario"] == e["scenario"] and i["src"] == e["src"]]
        if not hits:
            problems.append(f"{e['scenario']} from {e['src']} not detected")
            continue
        missing = set(e.get("sources", [])) - set(hits[0]["sources"])
        if missing:
            problems.append(f"{e['scenario']}: missing sources {sorted(missing)}")
    extra = len(data["incidents"]) - len(exp["incidents"])
    if extra > exp.get("max_extra_incidents", 0):
        problems.append(f"{extra} unexpected incidents (false positives?)")
    return problems


def main(argv: list[str] | None = None) -> int:
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="nsmlab")
    sub = ap.add_subparsers(dest="cmd", required=True)
    an = sub.add_parser("analyze")
    an.add_argument("--suricata", type=Path, required=True)
    an.add_argument("--zeek", type=Path, required=True)
    an.add_argument("--out", type=Path, default=Path("reports"))
    an.add_argument("--capture", default="traffic/lab-capture.pcap")
    an.add_argument("--et", type=Path, help="Suricata output dir of the ET Open run (reported separately)")
    ck = sub.add_parser("check")
    ck.add_argument("report", type=Path)
    ck.add_argument("expected", type=Path)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "check":
            problems = check(args.report, args.expected)
            for p in problems:
                print("FAIL", p)
            print("all expected detections present" if not problems else f"{len(problems)} problem(s)")
            return 1 if problems else 0
        ev = load(args.suricata, args.zeek)
        incidents, unmatched = correlate(ev)
        meta = _versions(args)
        if args.et:
            from collections import Counter
            from .logs import read_jsonl
            et = [e for e in read_jsonl(args.et / "eve.json") if e.get("event_type") == "alert"]
            meta["et_open"] = [{"signature": s, "count": c} for s, c in Counter(e["alert"]["signature"] for e in et).most_common()]
            rules = args.et / "rule-count.txt"
            meta["et_open_rules"] = rules.read_text().strip() if rules.exists() else "?"
        data = build(ev, incidents, unmatched, meta)
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "findings.json").write_text(to_json(data), encoding="utf-8")
        (args.out / "incident-report.md").write_text(to_markdown(data), encoding="utf-8")
        (args.out / "dashboard.html").write_text(to_html(data), encoding="utf-8")
        for i in data["incidents"]:
            print(f"{i['id']}  {i['severity']:<8} {i['technique']:<10} {i['title']:<34} {i['src']} -> {i['dst']}  [{', '.join(i['sources'])}]")
        print(f"\n{len(incidents)} incidents, {data['counts']['suricata_alerts']} Suricata alerts, {data['counts']['zeek_connections']} Zeek connections -> {args.out}")
        return 0
    except (FileNotFoundError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
