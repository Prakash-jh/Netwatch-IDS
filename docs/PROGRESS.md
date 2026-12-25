# NetWatch IDS – Progress Tracker

Last updated: 04 Dec 2026. Status key: ✅ Done (verified) · 🟡 Done in sandbox, VirtualBox run pending · ⏳ Pending (needs the team's laptop / VirtualBox) · ❌ Failed

## Approved decisions (04 Dec 2026)

| # | Decision |
|---|---|
| D1 | Ubuntu IDS VM is the lab gateway: **192.168.56.1** |
| D2 | Victim OS: **Ubuntu Desktop** (192.168.56.30); Attacker: Kali (192.168.56.20) |
| D3 | Gateway impersonation **always** alerts (Critical), even from a trusted device |
| D4 | Alert module owner: **Member 1** |
| D5 | 16-week schedule (synopsis Fig 14.2), Week 1 starts **04 Dec 2026** |
| D6 | Port-scan rule: TCP packets **without ACK** (and without RST) + UDP; distinct destination ports per source IP, > 20 in 10 s |
| D7 | Database: only `alerts` and `devices` tables (synopsis Table 11.1) |

## Summary

| Area | Status |
|---|---|
| Source code (6 modules + engine + app + config + dashboard) | ✅ complete |
| Automated tests | ✅ **98 passed** (unit tests + replay of 13 real recorded attack captures) |
| Sandbox lab with real Nmap / arpspoof / tcpdump | ✅ see [test_results/sandbox/RESULTS.md](test_results/sandbox/RESULTS.md) – **25 of 25 checks passed** (final run 04 Dec 2026, after all fixes) |
| Clean install from README | ✅ fresh Ubuntu 24.04 container and fresh Windows copy |
| Documentation, report materials, presentation, demo guide | ✅ complete |
| VirtualBox lab and official test runs (synopsis sections 10, 16) | ⏳ final testing session – [FINAL_TESTING_SESSION.md](FINAL_TESTING_SESSION.md) |

## Schedule (synopsis Fig 14.2 with real dates)

| Weeks | Dates | Task (WBS) | Status |
|---|---|---|---|
| 1–2 | 04 Dec – 17 Dec 2026 | Project planning & synopsis (1.0) | ✅ |
| 2–4 | 11 Dec – 31 Dec 2026 | Study of networks and Scapy (2.1) | ✅ material in slides / report; team study ongoing |
| 3–4 | 18 Dec – 31 Dec 2026 | VirtualBox lab setup (2.2) | ⏳ guide ready ([LAB_SETUP.md](LAB_SETUP.md)); sandbox equivalent ✅ |
| 4 | overlaps | Observation of attacks in Wireshark (2.3, methodology step 4) | 🟡 sandbox pcaps of every attack saved; Wireshark screenshots in the lab ⏳ |
| 4–5 | 25 Dec 2026 – 07 Jan 2027 | System design | ✅ [REPORT_MATERIALS.md](REPORT_MATERIALS.md) §2–§7 |
| 5–7 | 01 Jan – 21 Jan 2027 | Packet sniffer and reader (3.1) | ✅ code + tests; 🟡 VirtualBox run |
| 7–9 | 15 Jan – 04 Feb 2027 | Port scan detector (3.2) | ✅ code + tests; 🟡 VirtualBox run |
| 8–10 | 22 Jan – 11 Feb 2027 | ARP spoofing detector (3.3) | ✅ code + tests; 🟡 VirtualBox run |
| 10–12 | 05 Feb – 25 Feb 2027 | Alert module, database, dashboard (4.1–4.3) | ✅ code + tests; 🟡 VirtualBox run |
| 12–14 | 19 Feb – 11 Mar 2027 | Testing and fixing (5.1–5.3) | 🟡 sandbox complete, 4 real-traffic bugs found and fixed; official runs ⏳ |
| 13–15 | 26 Feb – 18 Mar 2027 | Report writing (6.1) | ✅ materials ready; final report document to be assembled by the team ⏳ |
| 16 | 19 Mar – 25 Mar 2027 | Presentation and final submission (6.2–6.3) | ✅ slide deck + [DEMO_GUIDE.md](DEMO_GUIDE.md); rehearsal ⏳ |

The implementation finished far ahead of the Gantt chart, so weeks 5–12 are free for the team to study and explain their own modules, build the lab, and run the official tests.

## Phase 1 – Study and preparation (WBS 2.1)

| Task | Topic | Status | Where |
|---|---|---|---|
| T1.1 | Packets & layers, MAC, IP, ports; Scapy | ✅ material | chat lesson; slides 2, 7, 8; REPORT_MATERIALS §5 |
| T1.2 | TCP flags; SYN / connect / FIN / NULL / Xmas probes; the "no-ACK" rule | ✅ material | REPORT_MATERIALS §5.1, slide 7, `detectors/port_scan.py` comments |
| T1.3 | UDP, UDP scans, service-port replies | ✅ material | same |
| T1.4 | ARP and ARP spoofing | ✅ material | REPORT_MATERIALS §5.2, slide 8 |
| T1.5 | Sniffing, promiscuous mode, pcap files, Wireshark | ✅ material | LAB_SETUP LV-04…LV-09, sandbox README |
| T1.6 | Sliding window and duplicate suppression | ✅ material | REPORT_MATERIALS §5.1, §5.3 |

## Phase 2 – Lab (WBS 2.2, 2.3)

| Task | Topic | Status |
|---|---|---|
| T2.1 | Install VirtualBox, VM folder on D:, Hyper-V note | ⏳ (laptop) |
| T2.2–T2.4 | IDS, Kali and Victim VMs | ⏳ (laptop) |
| T2.5 | Static IPs, gateway, NAT disconnect | ⏳ (laptop) |
| T2.6–T2.9 | LV-01 … LV-09 | ⏳ VirtualBox · ✅ sandbox equivalents (LV-01, 02, 04, 05, 07, 08) |
| T2.10 | Copy project into the IDS VM | ⏳ (laptop) |

### Lab verification results

| ID | Expected | Sandbox result | VirtualBox actual | Pass? |
|---|---|---|---|---|
| LV-01 | 3 different MACs | ✅ 3 different MACs | | |
| LV-02 | No internet, only 192.168.56.0/24 route | ✅ ping 8.8.8.8 fails (no route) | | |
| LV-03 | All pings succeed | (implied by every case) | | |
| LV-04 | IDS (Deny) does NOT see Kali↔Victim pings | ✅ 0 echo packets seen (learning switch) | | |
| LV-05 | IDS (Allow All) sees Kali↔Victim pings | ✅ 6 of 6 echo packets seen (hub mode) | | |
| LV-06 | `tcpdump -p` loses unicast; `promiscuity 1` during capture | not meaningful in the sandbox | | |
| LV-07 | IDS sees the Victim's unicast ARP reply | ✅ 3 of 3 replies seen | | |
| LV-08 | SYNs captured ≈ nmap packets sent; 0 dropped | ✅ 1,000 SYN probes captured; Nmap reported 1,001 raw packets sent; 0 dropped | | |
| LV-09 | All 6 scan types + arpspoof identified in Wireshark | pcaps saved in `docs/test_results/sandbox/pcaps/` | | |

## Phase 3–4 – Implementation (WBS 3.0, 4.0)

| Module | Files | Owner | Status |
|---|---|---|---|
| 8.1 Packet capture | `capture/sniffer.py` | Member 1 | ✅ |
| 8.2 Packet reader | `packet_reader/reader.py` | Member 1 | ✅ |
| Detection engine | `detectors/engine.py`, `detectors/trusted.py` | Member 1 | ✅ |
| 8.3 Port scan detector | `detectors/port_scan.py` | Member 2 | ✅ |
| 8.4 ARP spoofing detector | `detectors/arp_spoof.py` | Member 3 | ✅ |
| 8.5 Alert module | `alerts/alert_manager.py` | Member 1 (D4) | ✅ |
| 8.5 Database | `database/schema.sql`, `database/db.py` | Member 5 | ✅ |
| 8.6 Dashboard | `dashboard/routes.py`, `templates/`, `static/` | Member 5 | ✅ |
| Settings, entry point | `config.py`, `app.py` | Member 1 | ✅ |
| Tests | `tests/` (98 tests) | all | ✅ |
| Lab helper scripts | `lab/kali_attacks.sh`, `lab/ids_save_evidence.sh` | Member 4 | ✅ tested in the sandbox (LAB-SCRIPTS) |

## Phase 5 – Testing (WBS 5.0)

Sandbox results (real tools, real packets): [test_results/sandbox/RESULTS.md](test_results/sandbox/RESULTS.md). Official VirtualBox results: to be filled into [TEST_CASES.md](TEST_CASES.md) Part A/B.

Bugs found by testing and fixed (all re-tested):

| # | Found by | Problem | Fix |
|---|---|---|---|
| 1 | Sandbox TC-04 | Gateway known only from ping was unknown; first forged ARP reply became the baseline; alert blamed the real gateway, 15 s late | devices learned from all IPv4 packets; IDS reads its own MAC as gateway MAC |
| 2 | Sandbox ST-05 | 30 min of heavy downloads: IDS analysed only 25.9% of packets | kernel capture filter (no TCP packets with ACK/RST) → 100% |
| 3 | Sandbox ST-06 | 1000-probe Nmap burst overflowed the 200 KB capture buffer (only 36% of needed packets analysed) | 16 MB capture buffer → 100% |
| 4 | Clean Ubuntu install | Log file created by `sudo` crashed a later non-sudo run | screen-only logging fallback |
| 5 | Speed rule ST-01 | UDP scan detected after 7.4 s (Nmap's own pace) + 5 s refresh = 12.4 s > 10 s | refresh 2 s → worst case 9.37 s |

## Phase 6–7 – Documentation and presentation (WBS 6.0)

| Deliverable | Status |
|---|---|
| [README.md](../README.md) – install, configure, run, troubleshoot | ✅ verified on a clean Ubuntu 24.04 and a clean Windows copy |
| [LAB_SETUP.md](LAB_SETUP.md) – VirtualBox lab + LV checks | ✅ |
| [TEST_CASES.md](TEST_CASES.md) – procedures, sandbox results, blank VirtualBox columns | ✅ |
| [REPORT_MATERIALS.md](REPORT_MATERIALS.md) – architecture, DFD, flowchart, DB, decisions, WBS, Gantt, roles, risks, ethics, outcome, limitations, future scope | ✅ |
| [REQUIREMENTS_CHECKLIST.md](REQUIREMENTS_CHECKLIST.md) – every synopsis section traced | ✅ |
| [DEMO_GUIDE.md](DEMO_GUIDE.md) – live demo script + examiner questions | ✅ |
| [FINAL_TESTING_SESSION.md](FINAL_TESTING_SESSION.md) | ✅ |
| Slide deck (16 slides) | ✅ https://claude.ai/artifact/YbRouNgiTM1neXV4gauhL6 (private; downloadable as PowerPoint/PDF; fill in the team names on slide 1) |
| Screenshots | ✅ `docs/screenshots/dashboard_TC-08.png` (real data); lab screenshots ⏳ |
| Final report document (Word/PDF in the college format) | ⏳ team assembles from REPORT_MATERIALS.md |
