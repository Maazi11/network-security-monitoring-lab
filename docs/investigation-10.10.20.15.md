# Investigation: 10.10.20.15 (lab workstation)

Source: evidence/ from CI run 48368153108. All times UTC, 2026-12-09. Lab scenario, synthetic traffic.

## Trigger
INC-001 (critical): 20 Suricata alerts, SID 9000002, a known C2 user-agent from 10.10.20.15 to 198.51.100.77:8080.

## What I checked, in order
1. **Is it periodic?** Zeek conn.log, 10.10.20.15 → 198.51.100.77:8080: 20 connections from 09:06:59 to 09:26:01,
   mean interval 60.1 s, coefficient of variation 0.034. Human browsing doesn't look like that; a timer does.
2. **What does it send?** Zeek http.log: `GET /api/v2/check?id=WS07`, response `{"task":"sleep"}` (16 bytes). A
   check-in that is told to wait.
3. **What else did the host do?** Pivot on the source IP across all logs:
   - 09:15:00–09:15:58: 40 TXT queries to `*.t.exfil-lab.test`, first labels 52 characters of base32,
     entropy 4.44 bits/char (Zeek notice `DNS_Tunnel_Suspected` after the 10th query, Suricata SID 9000003).
   - 09:18:00: one connection to 198.51.100.200:80, 3.1 MB sent, 104 B received (`POST /upload`), with the same
     user-agent as the beacon (Suricata SID 9000005 + 9000002 on that flow).
4. **Scope:** no other internal host talks to 198.51.100.77, 198.51.100.200 or exfil-lab.test (Zeek conn/dns).

## Assessment
The host is most likely compromised: C2 check-ins (T1071.001), data staged out over DNS (T1071.004) and then a
bulk HTTP upload (T1048), all within 20 minutes and sharing one user-agent. Severity critical.

## Recommended actions
- Isolate 10.10.20.15 (EDR network containment), collect memory + triage artefacts before re-imaging.
- Block 198.51.100.77, 198.51.100.200 and `exfil-lab.test` at proxy/DNS; sinkhole the domain.
- Hunt the user-agent string and destinations in proxy/DNS logs for the last 30 days.
- Estimate the data loss: ~1.3 KB via DNS + 3 MiB via HTTP; identify the files from host artefacts.

## Separate findings (not part of this chain)
- INC-004: 10.10.20.23 scanned 200 ports on 10.10.20.40 (open: 22, 80, 135, 139, 445, 3389). Check whether
  it was an authorised scanner; if not, investigate that host.
- INC-005: `svc_report` logs in to legacy-app over plain HTTP Basic auth. Rotate the credential, move the app
  behind TLS. The password never appears in my reports.
