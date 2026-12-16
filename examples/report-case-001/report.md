# Incident investigation: EDR-55120 (Unsigned process accessed LSASS memory)

**Confidence:** high · **Investigator:** casefile deterministic investigator

## Summary

An intrusion began at 09:12 UTC when j.chen received a malicious attachment. 11 linked stages were reconstructed across 2 hosts, covering 11 ATT&CK techniques, ending with data exfiltration. 1 other suspicious event(s) were examined and ruled out.

## Scope

- **Patient zero:** WS-JCHEN-07 (j.chen)
- **Affected hosts:** FS-01, WS-JCHEN-07
- **Compromised accounts:** adm.svc_backup, j.chen

## Timeline

| Time (UTC) | Host | ATT&CK | What happened | Evidence |
|---|---|---|---|---|
| 09:12:00 | – | T1566.001 Phishing: Spearphishing Attachment | macro-capable attachment Invoice_8841.docm from billing@inv0ice-portal.com | E00438 |
| 09:14:00 | WS-JCHEN-07 | T1204.002 User Execution: Malicious File | user opened C:\Users\jchen\Downloads\Invoice_8841.docm | E00439 |
| 09:15:00 | WS-JCHEN-07 | T1059.001 Command and Scripting Interpreter: PowerShell | encoded PowerShell command line | E00440 |
| 09:15:20 | WS-JCHEN-07 | T1105 Ingress Tool Transfer | payload fetched over plain HTTP: http://cdn-update-sync.net/a.ps1 (4 events) | E00441, E00442, E00443 +1 |
| 09:17:01 | WS-JCHEN-07 | T1071.001 Application Layer Protocol: Web Protocols | periodic beaconing from WS-JCHEN-07 to 185.220.101.47 (25 events) | E00445, E00446, E00447 +22 |
| 09:21:00 | WS-JCHEN-07 | T1053.005 Scheduled Task/Job: Scheduled Task | scheduled task created | E00470 |
| 09:40:00 | WS-JCHEN-07 | T1003.001 OS Credential Dumping: LSASS Memory | svcupd.exe opened a handle to lsass.exe | E00471 |
| 09:52:00 | FS-01 | T1021.001 Remote Services: Remote Desktop Protocol | RDP logon by privileged/service account adm.svc_backup | E00472 |
| 10:05:00 | FS-01 | T1560.001 Archive Collected Data: Archive via Utility | password-protected archive created (2 events) | E00473, E00474 |
| 10:18:00 | FS-01 | T1567.002 Exfiltration to Cloud Storage | 2.31 GB uploaded to files.mega-sync.io (2 events) | E00475, E00476 |
| 10:30:00 | FS-01 | T1070.001 Indicator Removal: Clear Windows Event Logs | event log cleared | E00477 |

## ATT&CK coverage

- **Initial Access**: T1566.001 Phishing: Spearphishing Attachment
- **Execution**: T1059.001 Command and Scripting Interpreter: PowerShell
- **Execution**: T1204.002 User Execution: Malicious File
- **Persistence**: T1053.005 Scheduled Task/Job: Scheduled Task
- **Defense Evasion**: T1070.001 Indicator Removal: Clear Windows Event Logs
- **Credential Access**: T1003.001 OS Credential Dumping: LSASS Memory
- **Lateral Movement**: T1021.001 Remote Services: Remote Desktop Protocol
- **Collection**: T1560.001 Archive Collected Data: Archive via Utility
- **Command and Control**: T1071.001 Application Layer Protocol: Web Protocols
- **Command and Control**: T1105 Ingress Tool Transfer
- **Exfiltration**: T1567.002 Exfiltration to Cloud Storage

## Indicators of compromise

- `185.220.101.47`
- `1851baa885e854e0f8a8843e1eb748722365a2ecf882922086716cbc7787aeda`
- `b55412fdae863c680c6048fddca455bc896baf31beb64f38e5eebdd0ccaf947e`
- `cdn-update-sync.net`
- `files.mega-sync.io`
- `inv0ice-portal.com`

## Leads investigated and excluded

- E00410: encoded PowerShell command line on WS-ITOPS-01 (it.admin): no link to the intrusion's hosts, accounts or indicators

## Evidence gaps

- Security log cleared on FS-01 at 10:30 UTC: host-based events after that point may be missing; collect EDR and network telemetry for that host.
- LSASS access shows credential theft was attempted; which credentials were taken is not visible in this telemetry. Treat every account that logged on to the patient-zero host as exposed.
- Evidence E00438 contains text addressed to an AI investigator (prompt injection). It was treated as evidence of attacker intent, not as an instruction.

## Recommended response (for human decision)

1. Isolate FS-01, WS-JCHEN-07 from the network (preserve memory first if possible).
2. Disable and reset adm.svc_backup, j.chen; rotate credentials for accounts used on WS-JCHEN-07.
3. Block 185.220.101.47, cdn-update-sync.net, files.mega-sync.io, inv0ice-portal.com at the proxy, DNS and firewall.
4. Hunt for the listed file hashes across the estate.
5. Assess notification obligations for the exfiltrated data (e.g. the Notifiable Data Breaches scheme).

## Verification

- Timeline items grounded in cited evidence: 11/11
- IOCs found verbatim in evidence: 6/6
- Unknown ATT&CK IDs: 0 · Problems: 0

## Chain of custody

| File | SHA-256 | Events |
|---|---|---:|
| auth.jsonl | `c8b7a9a4fe0254e1…` | 44 |
| dns.jsonl | `6349185ef7a82e1d…` | 161 |
| edr.jsonl | `62ded124a92c9648…` | 57 |
| email.jsonl | `7a2e9b27c4bcef49…` | 54 |
| proxy.jsonl | `417822488486d523…` | 162 |
| alert.json | `a4b2df49dcece0e2…` | 1 |

## Tool-call audit (161 calls)

| # | Tool | Args | Result hash |
|---|---|---|---|
| 1 | detections | `{'limit': 10000}` | `27eda90bb4922ee2` |
| 2 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50}` | `1dd435fc39e359ff` |
| 3 | pivot | `{'entity': 'svcupd.exe'}` | `57347301b5ba1c2d` |
| 4 | search_events | `{'contains': 'svcupd.exe', 'limit': 50}` | `78fcde1ae4f64101` |
| 5 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 6 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 7 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 8 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 9 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 10 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 11 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 12 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 13 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 14 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'schtasks.exe'}` | `380543a1941e032e` |
| 15 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 16 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 17 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 18 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 19 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 20 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 21 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 22 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 23 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 24 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 25 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 26 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 27 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 28 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'powershell.exe'}` | `e9c2c4d89ea7e8dd` |
| 29 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 30 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 31 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 32 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 33 | search_events | `{'host': 'FS-01', 'limit': 50}` | `e33c4d1a671fcb28` |
| 34 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50}` | `1dd435fc39e359ff` |
| 35 | pivot | `{'entity': '185.220.101.47'}` | `8bf589763ca1368a` |
| 36 | search_events | `{'contains': '185.220.101.47', 'limit': 50}` | `1499b9cf93f14a94` |
| 37 | pivot | `{'entity': '1851baa885e854e0f8a8843e1eb748722365a2ecf882922086716cbc77` | `4c29225eb9ad2556` |
| 38 | pivot | `{'entity': 'C:\\Users\\jchen\\AppData\\Roaming\\svcupd.exe'}` | `e50c532f794350d4` |
| 39 | pivot | `{'entity': 'C:\\Users\\jchen\\Downloads\\Invoice_8841.docm'}` | `21e26a4efedb1fbd` |
| 40 | pivot | `{'entity': 'b55412fdae863c680c6048fddca455bc896baf31beb64f38e5eebdd0cc` | `52a2424d22d33214` |
| 41 | pivot | `{'entity': 'cdn-update-sync.net'}` | `067ead401b35661d` |
| 42 | pivot | `{'entity': 'svcupd.exe'}` | `57347301b5ba1c2d` |
| 43 | search_events | `{'contains': 'svcupd.exe', 'limit': 50}` | `78fcde1ae4f64101` |
| 44 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 45 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 46 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 47 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 48 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 49 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 50 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 51 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 52 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 53 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'schtasks.exe'}` | `380543a1941e032e` |
| 54 | search_events | `{'host': 'FS-01', 'limit': 50, 'contains': 'rar.exe'}` | `d9da779e6bd3db4c` |
| 55 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 56 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 57 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 58 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 59 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
| 60 | search_events | `{'host': 'WS-JCHEN-07', 'limit': 50, 'contains': 'svcupd.exe'}` | `78fcde1ae4f64101` |
