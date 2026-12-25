# NetWatch IDS – Requirement Checklist against the Synopsis

Every section of the 17-page synopsis, where it is implemented, and how it is proven.

**Status key**
- **✅ Sandbox** – implemented and verified with real tools and real packets in the sandbox lab ([results](test_results/sandbox/RESULTS.md)); the official VirtualBox run is still to be done in the final testing session.
- **✅ Unit** – implemented and verified by automated tests (`pytest`).
- **✅ Done** – document / design deliverable finished.
- **⏳ Lab** – needs the VirtualBox lab on the team's laptop ([FINAL_TESTING_SESSION.md](FINAL_TESTING_SESSION.md)).
- **📄 Report** – content for the written report; material prepared in [REPORT_MATERIALS.md](REPORT_MATERIALS.md).
- **— Excluded** – out of scope according to the synopsis itself.

| Synopsis | Requirement | Where | Proof | Status |
|---|---|---|---|---|
| Front matter | Certificate, contents, lists of figures and tables | Final report | – | 📄 Report |
| 1 | Title "NetWatch IDS: A Simple Intrusion Detection System that Sniffs Packets and Flags Anomalies like Port Scans or ARP Spoofing" | README, dashboard header, slides | TC-08 (header shown) | ✅ Done |
| 2 | Abstract: Scapy capture, two rules, print + SQLite + Flask, VirtualBox testing | Whole system | TC-01 … TC-08 | ✅ Sandbox · ⏳ Lab |
| 3.1 | Background concepts (packets, IP, MAC, ARP, ports, IDS) | Report, slides 2, 7, 8 | – | 📄 Report |
| 3.2 | Need for the project | Report, slide 2 | – | 📄 Report |
| 3.3 | Scope: capture, detect 2 attacks, save, dashboard; **no blocking, no message contents, no other attacks** | No blocking code exists; `PacketInfo` has no payload field | `test_payload_is_never_kept` | ✅ Unit |
| 4 | Problem statement | Report | – | 📄 Report |
| 5 | Obj. 1 – capture packets with Scapy | `capture/sniffer.py` | TC-01, LV-08, ST-05 | ✅ Sandbox · ⏳ Lab |
| 5 | Obj. 2 – read IP, MAC, port | `packet_reader/reader.py` | `test_reader.py`, TC-01 | ✅ Sandbox |
| 5 | Obj. 3 – detect port scans by counting ports | `detectors/port_scan.py` | TC-02, TC-02A–D, TC-03 | ✅ Sandbox · ⏳ Lab |
| 5 | Obj. 4 – detect ARP spoofing by MAC change | `detectors/arp_spoof.py` | TC-04, TC-05 | ✅ Sandbox · ⏳ Lab |
| 5 | Obj. 5 – alerts on screen + SQLite | `alerts/alert_manager.py`, `database/` | ST-03 (unit), console logs, TC-08 | ✅ Sandbox |
| 5 | Obj. 6 – Flask dashboard | `dashboard/`, `templates/`, `static/` | TC-08, screenshots | ✅ Sandbox · ⏳ Lab |
| 5 | Obj. 7 – test safely in VirtualBox with Nmap and arpspoof | [LAB_SETUP.md](LAB_SETUP.md), `lab/` scripts | LV-01 … LV-09 | ⏳ Lab |
| 6.1 | Literature survey (Denning, Snort, Zeek, NIST, arpwatch) | Report, slide 4 | – | 📄 Report |
| 6.2 | Table 6.1 comparison – our column claims "Yes" for port scans, ARP, easy setup, dashboard, beginners | Slide 4 | Port scans / ARP: test results; easy setup: clean-install check (README on fresh Ubuntu 24.04 and Windows); dashboard: TC-08 | ✅ Sandbox |
| 7.1 | Sniffer → reader → two detectors → print / save / show | `detectors/engine.py`, `app.py` | TC-08 (all paths together) | ✅ Sandbox |
| 7.2 | Table 7.1 alert fields: type, attacker IP, MAC, target, details, level, time (DD-MM-YYYY) | `alerts` table, dashboard `display_time` | `test_display_time_format`, TC-02 alert row | ✅ Sandbox |
| 7.3 | Advantages: simple, free, lightweight, clear results, safe, **easy to extend** | One detector = one file, called by the engine | design review | ✅ Done |
| 8.1 | Capture module: `sniff()`, continuous, background; Npcap on Windows / libpcap on Linux | `AsyncSniffer` background thread; runs on Ubuntu (Table 10.1). On Windows live capture refuses with a clear message (Npcap not needed for the design) | TC-01; Windows clean check | ✅ Sandbox |
| 8.2 | Reader extracts only the needed details | `parse_packet()` | `test_reader.py` | ✅ Unit |
| 8.3 | Port scan module: per-source list, entries > 10 s removed, > 20 ports → alert with IP and count | `PortScanDetector` sliding window | `test_20_ports_is_not_a_scan`, `test_21_ports_is_a_scan`, `test_old_ports_leave_the_10_second_window`, TC-02 | ✅ Sandbox |
| 8.4 | ARP module: first MAC saved, later different MAC in a reply → alert, router → Critical | `ArpSpoofDetector` | TC-04 (Critical), TC-05 (Medium) | ✅ Sandbox |
| 8.5 | Alert module: print, save, same alert from same attacker once per minute | `AlertManager` | ST-02 (150 s → exactly 3 alerts), `test_same_alert_within_one_minute_is_suppressed` | ✅ Sandbox |
| 8.6 | Dashboard: latest alerts, totals of port scan and ARP alerts, device list, auto-refresh every few seconds | `dashboard.html` (refresh 2 s) | TC-08 | ✅ Sandbox · ⏳ Lab |
| 9.1 | Table 9.1: src/dst IP, dst port, src MAC, ARP sender IP+MAC, time | `PacketInfo` (also dst MAC, src port, TCP flags, ARP target – header fields the rules need) | `test_reader.py` | ✅ Unit |
| 9.2 | Table 9.2: SYN, connect, UDP, FIN / NULL / Xmas scans | "TCP without ACK, or UDP" probe rule | TC-02, TC-02A, TC-03, TC-02B, TC-02C, TC-02D | ✅ Sandbox · ⏳ Lab |
| 9.3 | Table 9.3: rules and limits in a settings file | `config.py` (`PORT_SCAN_THRESHOLD = 20`, `PORT_SCAN_WINDOW_SECONDS = 10`) | `test_shipped_limits_match_synopsis_table_9_3` | ✅ Unit |
| 9.3 | Trusted devices list, ignored | `config.TRUSTED_DEVICES`, `detectors/trusted.py`; gateway impersonation still alerts (decision D3) | TC-07, TC-07B | ✅ Sandbox · ⏳ Lab |
| 10 | Table 10.1: IDS (Ubuntu), attacker (Kali), victim (Ubuntu or Windows) on a private network with no outside connection | [LAB_SETUP.md](LAB_SETUP.md) | LV-01, LV-02 | ⏳ Lab (sandbox equivalent ✅) |
| 10 | IDS adapter promiscuous "Allow All" so it sees other VMs' traffic | LAB_SETUP T2.2 | LV-04 (control) / LV-05 / LV-07; LV-06 VirtualBox only | ⏳ Lab (sandbox equivalent ✅) |
| 10 | Table 10.2: High = port scan, Critical = gateway spoofing, Medium = other spoofing | Detectors + database `CHECK` | TC-02 / TC-04 / TC-05 | ✅ Sandbox |
| 11.1 | Figure 11.1 architecture | REPORT_MATERIALS §2, slide 5 | – | ✅ Done |
| 11.2 | Figure 11.2 Level 0 DFD | REPORT_MATERIALS §3 | – | ✅ Done |
| 11.3 | Figure 11.3 detection flowchart | REPORT_MATERIALS §4 (updated with the new decisions) | – | ✅ Done |
| 11.4 | Table 11.1: exactly two tables with the listed fields | `database/schema.sql` | `test_database_has_exactly_the_two_tables`, `test_alert_columns_match_table_11_1` | ✅ Unit |
| 12.1 | FR-01 capture from the selected adapter | `config.INTERFACE`, `--interface`, start-up check | TC-01; wrong-interface message (clean Ubuntu check) | ✅ Sandbox |
| 12.1 | FR-02 read IP, MAC, port, ARP details | reader | `test_reader.py` | ✅ Unit |
| 12.1 | FR-03 > 20 ports in 10 s → port scan | port scan detector | TC-02 | ✅ Sandbox |
| 12.1 | FR-04 MAC of a known IP changes → ARP spoofing | ARP detector | TC-04, TC-05 | ✅ Sandbox |
| 12.1 | FR-05 print and save each alert | alert module | console logs + `alerts` rows of every case | ✅ Sandbox |
| 12.1 | FR-06 dashboard shows latest alerts and known devices | dashboard | TC-08 | ✅ Sandbox |
| 12.1 | FR-07 limits and trusted devices changed in a settings file | `config.py` + validation at start-up | TC-07, `test_bad_values_are_reported` | ✅ Sandbox |
| 12.2 | Accuracy: all test attacks detected, very few false alarms | – | all attack cases detected; TC-06: 30 min normal traffic | ✅ Sandbox · ⏳ Lab |
| 12.2 | Speed: alert within 10 s of the attack starting | per-packet detection; 2 s dashboard refresh | ST-01 | ✅ Sandbox · ⏳ Lab |
| 12.2 | Usability: single simple page | one-page dashboard | TC-08, screenshots | ✅ Sandbox |
| 12.2 | Privacy: only addresses and ports, contents never saved | no payload field; schema has no content column; test captures saved headers-only | `test_payload_is_never_kept` | ✅ Unit |
| 12.2 | Maintainability: small modules, new detectors can be added | 6 modules + engine | design review | ✅ Done |
| 13 | Table 13.1 hardware: i5, 8 GB RAM, 60 GB disk | Team laptop: i7-9750H, 16 GB RAM, 412 GB free on D: (only 9 GB on C: → VMs on D:) | checked on the laptop | ✅ Done |
| 13 | Table 13.2 software: Windows/Ubuntu, VirtualBox, Python 3, Scapy, Flask + HTML/CSS, SQLite, Nmap, arpspoof, Wireshark, VS Code, Git | `requirements.txt` (Scapy 2.8.0, Flask 3.1.3, pytest 9.2.0); no other technology in the system | clean-install checks | ✅ Done (VirtualBox, Kali, Wireshark: ⏳ Lab) |
| 14.1 | Figure 14.1 WBS | REPORT_MATERIALS §8 with status | – | ✅ Done |
| 14.2 | Figure 14.2 16-week Gantt | REPORT_MATERIALS §9 with real dates (Week 1 = 04 Dec 2026, Week 16 = 19–25 Mar 2027) | – | ✅ Done |
| 14.3 | Table 14.1 five member roles | REPORT_MATERIALS §10 (alert module → Member 1, decision D4) | – | ✅ Done |
| 14.4 | Table 14.2 risk assessment | REPORT_MATERIALS §11 with what was done for each risk | – | ✅ Done |
| 15 | Iterative Waterfall: planning, study, lab setup, observation, design, implementation, testing, documentation | PROGRESS.md; iterations: three real-traffic findings sent the work back from testing to implementation | – | ✅ Done (lab steps ⏳) |
| 16 | Testing plan: each attack several times; alert, time, false alarms | [TEST_CASES.md](TEST_CASES.md): 3 runs per case | sandbox: every case run with real tools | ✅ Sandbox · ⏳ Lab |
| 16 | TC-01 start IDS, packets captured, devices listed | – | TC-01 | ✅ Sandbox · ⏳ Lab |
| 16 | TC-02 Nmap SYN scan → High with attacker IP | – | TC-02 | ✅ Sandbox · ⏳ Lab |
| 16 | TC-03 Nmap UDP scan → Port Scan alert | – | TC-03 | ✅ Sandbox · ⏳ Lab |
| 16 | TC-04 arpspoof as router → Critical | – | TC-04 | ✅ Sandbox · ⏳ Lab |
| 16 | TC-05 arpspoof as victim → Medium | – | TC-05 | ✅ Sandbox · ⏳ Lab |
| 16 | TC-06 browse and copy files 30 min → no / very few false alarms | – | TC-06 (30 min) | ✅ Sandbox · ⏳ Lab |
| 16 | TC-07 scan from a trusted device → no alert | – | TC-07 | ✅ Sandbox · ⏳ Lab |
| 16 | TC-08 open the dashboard → alerts and device list | – | TC-08 | ✅ Sandbox · ⏳ Lab |
| 17 | Ethics: lab only, no contents, IT Act 2000 | Kali script refuses to run with internet access; sandbox has no network adapter; headers-only captures | LV-02, LAB-SCRIPTS | ✅ Sandbox |
| 18 | Expected outcome: working program, detection within seconds, dashboard with device list | – | TC results, ST-01 | ✅ Sandbox · ⏳ Lab |
| 19 | Limitations | README, REPORT_MATERIALS §14, slide 15 | – | ✅ Done |
| 20 | Future scope: ping sweeps, SYN floods, DNS spoofing, e-mail alerts, blocking, machine learning | REPORT_MATERIALS §15, slide 15 | not implemented by design | — Excluded |
| 21 | Conclusion | slide 16, report | – | 📄 Report |
| 22 | References [1]–[8] | report, slide 4 | – | 📄 Report |

## Deviations and additions (all explained in REPORT_MATERIALS §7)

Nothing in the synopsis was removed or changed. Additions made during implementation, each justified by a test:

1. Probe rule "TCP without ACK/RST, or UDP" – needed to detect all six scan types of Table 9.2 without false alarms (approved decision D6).
2. Devices are also learned from ping and other IPv4 packets, and the IDS reads its own MAC as the gateway's – found with real traffic (forged gateway MAC was trusted).
3. Kernel capture filter and 16 MB buffer – found with real traffic (ST-05: 25.9% → 100%; ST-06: 36% → 100%).
4. Dashboard refresh 2 s instead of the planned 5 s – speed requirement margin (synopsis says "every few seconds").
5. `--pcap` option – lets saved captures (from Wireshark/tcpdump) be analysed for repeatable tests; does not change live behaviour.
6. Log file fallback – found on a clean Ubuntu install.
