import importlib.util
import json
from pathlib import Path

from nsmlab import behaviour
from nsmlab.cli import check
from nsmlab.correlate import correlate
from nsmlab.logs import Evidence, is_internal, scrub
from nsmlab.report import build, to_html

ROOT = Path(__file__).resolve().parents[1]
T = 1796806800.0


def conn(uid, src, dst, dport, ts, state="SF", ob=100, proto="tcp", history="ShADadFf", service="http"):
    return {"uid": uid, "ts": ts, "id.orig_h": src, "id.orig_p": 50000, "id.resp_h": dst, "id.resp_p": dport, "proto": proto,
            "conn_state": state, "orig_bytes": ob, "resp_bytes": 50, "history": history, "service": service, "duration": 0.1}


def alert(sid, src, dst, dport, ts, app="http"):
    from datetime import datetime, timezone
    stamp = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
    return {"event_type": "alert", "timestamp": stamp, "src_ip": src, "src_port": 50000, "dest_ip": dst, "dest_port": dport,
            "app_proto": app, "alert": {"signature_id": sid, "signature": f"sig {sid}", "severity": 2}}


def test_internal_ranges():
    assert is_internal("10.10.20.15") and is_internal("192.168.1.1") and not is_internal("198.51.100.77")
    assert not is_internal("not-an-ip")


def test_scrub_removes_secrets_recursively():
    assert scrub({"a": 1, "password": "x", "http": {"Authorization": "Basic Zm9v", "uri": "/"}}) == {"a": 1, "http": {"uri": "/"}}


def test_port_scan_threshold_and_window():
    ev = Evidence(zeek={"conn": [conn(f"C{p}", "10.0.0.5", "10.0.0.9", p, T + p * 0.05, "REJ", history="Sr") for p in range(1, 61)]})
    (f,) = behaviour.port_scan(ev)
    assert f.metrics["ports"] == 60 and f.src == "10.0.0.5"
    slow = Evidence(zeek={"conn": [conn(f"C{p}", "10.0.0.5", "10.0.0.9", p, T + p * 5, "REJ") for p in range(1, 61)]})
    assert behaviour.port_scan(slow) == []


def test_beaconing_needs_regular_intervals_to_external():
    regular = [conn(f"B{i}", "10.0.0.5", "198.51.100.7", 8080, T + i * 60 + (1 if i % 2 else -1)) for i in range(12)]
    (f,) = behaviour.beaconing(Evidence(zeek={"conn": regular}))
    assert f.metrics["connections"] == 12 and f.metrics["cv"] < 0.15
    irregular = [conn(f"I{i}", "10.0.0.5", "198.51.100.7", 443, T + t) for i, t in enumerate([0, 7, 90, 95, 300, 302, 600, 1000, 1001, 1500])]
    assert behaviour.beaconing(Evidence(zeek={"conn": irregular})) == []
    internal = [conn(f"N{i}", "10.0.0.5", "10.0.0.80", 80, T + i * 60) for i in range(12)]
    assert behaviour.beaconing(Evidence(zeek={"conn": internal})) == []


def test_dns_tunnel_long_labels_only():
    long = [{"uid": f"D{i}", "ts": T + i, "id.orig_h": "10.0.0.5", "query": "a" * 30 + "bcdefghij2345" * 2 + f".{i}.t.evil.test", "qtype_name": "TXT"} for i in range(12)]
    short = [{"uid": f"S{i}", "ts": T + i, "id.orig_h": "10.0.0.6", "query": "www.example.org", "qtype_name": "A"} for i in range(50)]
    (f,) = behaviour.dns_tunnel(Evidence(zeek={"dns": long + short}))
    assert f.dst == "evil.test" and f.metrics["queries"] == 12 and f.metrics["qtypes"] == ["TXT"]


def test_cleartext_auth_reports_username_not_password():
    ev = Evidence(zeek={"http": [{"uid": "H1", "ts": T, "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.9", "id.resp_p": 80,
                                  "host": "app", "uri": "/admin", "username": "svc", "password": "secret"}]})
    (f,) = behaviour.cleartext_auth(Evidence(zeek={"http": [scrub(r) for r in ev.zeek["http"]]}))
    assert "svc" in f.detail and "secret" not in json.dumps(f.__dict__)


def test_large_upload_external_only():
    ev = Evidence(zeek={"conn": [conn("U1", "10.0.0.5", "198.51.100.200", 80, T, ob=3_000_000),
                                 conn("U2", "10.0.0.5", "10.0.0.9", 445, T, ob=9_000_000)]})
    (f,) = behaviour.large_upload(ev)
    assert f.dst == "198.51.100.200:80"


def test_correlation_confirms_and_escalates_chain():
    conns = [conn(f"B{i}", "10.0.0.5", "198.51.100.7", 8080, T + i * 60) for i in range(10)]
    conns.append(conn("U1", "10.0.0.5", "198.51.100.200", 80, T + 700, ob=3_000_000))
    ev = Evidence(suricata=[alert(9000002, "10.0.0.5", "198.51.100.7", 8080, T + 60), alert(9999, "10.9.9.9", "1.2.3.4", 80, T)],
                  zeek={"conn": conns})
    incidents, unmatched = correlate(ev)
    beacon = next(i for i in incidents if i.finding.scenario == "S2")
    assert beacon.sources == ["zeek-behaviour", "suricata"] and beacon.severity == "critical"
    assert any("exfiltration chain" in r for r in beacon.reasons)
    assert [a["alert"]["signature_id"] for a in unmatched] == [9999]


def test_check_reports_missing_and_extra(tmp_path):
    rep = tmp_path / "r.json"
    rep.write_text(json.dumps({"incidents": [{"scenario": "S2", "src": "10.0.0.5", "sources": ["zeek-behaviour"]},
                                             {"scenario": "S9", "src": "x", "sources": []}]}))
    exp = tmp_path / "e.json"
    exp.write_text(json.dumps({"max_extra_incidents": 0, "incidents": [{"scenario": "S2", "src": "10.0.0.5", "sources": ["zeek-behaviour", "suricata"]},
                                                                      {"scenario": "S1", "src": "10.0.0.6"}]}))
    problems = check(rep, exp)
    assert any("missing sources" in p for p in problems) and any("S1" in p for p in problems)


def test_dashboard_escapes_log_content():
    ev = Evidence(suricata=[alert(1, "10.0.0.5", "8.8.8.8", 53, T, "dns") | {"alert": {"signature_id": 1, "signature": "<script>x</script>", "severity": 1}}],
                  zeek={"conn": []})
    html = to_html(build(ev, [], ev.alerts))
    assert "<script>x</script>" not in html and "&lt;script&gt;" in html


def test_capture_is_reproducible(tmp_path):
    spec = importlib.util.spec_from_file_location("gen", ROOT / "traffic" / "generate_pcap.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    out = gen.main(tmp_path / "x.pcap")
    assert out.read_bytes() == (ROOT / "traffic" / "lab-capture.pcap").read_bytes()


def test_capture_checksums_valid():
    spec = importlib.util.spec_from_file_location("val", ROOT / "scripts" / "validate_pcap.py")
    val = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(val)
    n, bad, protos = val.validate(ROOT / "traffic" / "lab-capture.pcap")
    assert bad == 0 and n > 3000 and protos["udp"] == 160


def test_notices_attach_only_to_their_scenario():
    conns = [conn(f"B{i}", "10.0.0.5", "198.51.100.7", 8080, T + i * 60) for i in range(10)]
    dns = [{"uid": f"D{i}", "ts": T + 100 + i, "id.orig_h": "10.0.0.5", "query": "a" * 45 + f".{i}.t.evil.test", "qtype_name": "TXT"} for i in range(12)]
    notice = {"ts": T + 110, "note": "NSMLab::DNS_Tunnel_Suspected", "src": "10.0.0.5", "msg": "x"}
    incidents, _ = correlate(Evidence(zeek={"conn": conns, "dns": dns, "notice": [notice]}))
    by = {i.finding.scenario: i for i in incidents}
    assert by["S3"].notices == [notice] and by["S2"].notices == []
