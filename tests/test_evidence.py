"""Tests against real Suricata 7.0.17 / Zeek 9.0.2 output archived from CI (evidence/)."""
import json
from pathlib import Path

from nsmlab.cli import check, main
from nsmlab.correlate import correlate
from nsmlab.logs import load

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "evidence"


def test_real_output_meets_expectations(tmp_path, capsys):
    assert main(["analyze", "--suricata", str(EV / "suricata"), "--zeek", str(EV / "zeek"), "--et", str(EV / "suricata-et"), "--out", str(tmp_path)]) == 0
    assert check(tmp_path / "findings.json", ROOT / "expected.json") == []


def test_every_lab_alert_is_explained():
    incidents, unmatched = correlate(load(EV / "suricata", EV / "zeek"))
    assert unmatched == []
    assert sum(len(i.alerts) for i in incidents) == 25
    assert {i.finding.scenario: i.severity for i in incidents} == {"S1": "medium", "S2": "critical", "S3": "critical", "S4": "medium", "S5": "critical"}


def test_beacon_metrics_from_real_zeek_conn_log():
    incidents, _ = correlate(load(EV / "suricata", EV / "zeek"))
    b = next(i for i in incidents if i.finding.scenario == "S2").finding
    assert b.metrics["connections"] == 20 and 55 <= b.metrics["mean_interval"] <= 65 and b.metrics["cv"] < 0.1


def test_no_credentials_in_any_report_or_evidence_file():
    secret, secret_b64 = "Winter2026!", "c3ZjX3JlcG9ydDpXaW50ZXIyMDI2IQ"
    for p in EV.rglob("*"):
        if p.is_file():
            text = p.read_text(encoding="utf-8", errors="ignore")
            assert secret not in text and secret_b64 not in text, p


def test_et_open_second_opinion_is_quiet_on_stream_level():
    et = [json.loads(l) for l in (EV / "suricata-et" / "eve.json").read_text().splitlines() if '"event_type":"alert"' in l]
    assert not [a for a in et if "STREAM" in a["alert"]["signature"]]   # generator produces valid TCP windows
