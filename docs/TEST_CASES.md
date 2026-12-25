# NetWatch IDS – Test Cases (synopsis section 16, Table 16.1)

Owner: **Member 4 (Lab and testing)**, with the module owners. Schedule: weeks 12–14 (19 Feb – 11 Mar 2027).

**How to test (synopsis section 16):** run each attack **3 times**. For every run record whether an alert appeared, how long it took, and whether normal use caused any false alarm. Start each case with a fresh database so results do not mix:

```bash
cd ~/NetWatch_IDS && sudo rm -f data/netwatch.db* && sudo ./venv/bin/python app.py
```

Before every session: NAT adapters disconnected and LV-02 passed ([LAB_SETUP.md](LAB_SETUP.md)). Wait more than 60 seconds between two runs of the same attack, or restart the IDS – otherwise the once-per-minute rule correctly hides the repeat.

Kali's lab adapter is `eth1` in the commands below (check with `ip -br addr`).

---

## Part A – Official test cases (VirtualBox lab) – to be filled in by the team

| ID | Test case (Table 16.1) | Steps | Expected result | Run 1 | Run 2 | Run 3 | Pass? |
|---|---|---|---|---|---|---|---|
| **TC-01** | Start NetWatch IDS on the IDS machine | Start the IDS; from Kali `ping -c 2 192.168.56.30` and `ping -c 2 192.168.56.1` | Packet counter rises; devices table lists .1, .20, .30 with the MACs from LV-01; no alerts | | | | |
| **TC-02** | Nmap SYN scan from the attacker on the victim | Kali: `sudo nmap -sS 192.168.56.30` | **Port Scan, High**, attacker 192.168.56.20 + Kali MAC, target 192.168.56.30, within 10 s | | | | |
| **TC-03** | Nmap UDP scan on the victim | Kali: `sudo nmap -sU 192.168.56.30` (stop with Ctrl+C after 90 s if needed) | Port Scan alert shown – or, if not, record the measured probe rate (see Part C note) | | | | |
| **TC-04** | Run arpspoof to pretend to be the router | Kali: `sudo arpspoof -i eth1 -t 192.168.56.30 192.168.56.1` for 15 s, Ctrl+C | **ARP Spoofing, Critical**, target 192.168.56.1, attacker MAC = Kali, attacker IP 192.168.56.20 | | | | |
| **TC-05** | Run arpspoof to pretend to be the victim | Kali: `sudo arpspoof -i eth1 -t 192.168.56.1 192.168.56.30` for 15 s | **ARP Spoofing, Medium**, target 192.168.56.30 | | | | |
| **TC-06** | Browse websites and copy files for 30 minutes | IDS VM: `python3 -m http.server 8000` in a folder with some files. Victim: browse `http://192.168.56.1:8000` in Firefox, download files, `scp` files to the IDS VM (`sudo apt install openssh-server` on the IDS first), ping. Kali: browse the same site. 30 minutes. | **No alerts** (or very few, each explained) | | | | |
| **TC-07** | Scan from a trusted device | Add `{"name": "Kali", "ip": "192.168.56.20", "mac": "<Kali MAC>"}` to `TRUSTED_DEVICES`, restart IDS, repeat TC-02. Then remove it, restart, repeat TC-02 (control). | No alert while trusted; alert again after removing | | | | |
| **TC-08** | Open the dashboard | After TC-02 + TC-04 + TC-05 in one session: open http://127.0.0.1:5000; compare with `sqlite3 data/netwatch.db "SELECT level, COUNT(*) FROM alerts GROUP BY level;"` | Cards = database counts; every alert and device shown with the right severity badge; page updates by itself within 2 s | | | | |

## Part B – Supplementary tests (cover Table 9.2 and the requirements)

| ID | Covers | Steps | Expected | Run 1 | Run 2 | Run 3 | Pass? |
|---|---|---|---|---|---|---|---|
| TC-02A | TCP connect scan (9.2) | `sudo nmap -sT 192.168.56.30` | Port Scan, High | | | | |
| TC-02B | FIN scan (9.2) | `sudo nmap -sF 192.168.56.30` | Port Scan, High, details "FIN probes" | | | | |
| TC-02C | NULL scan (9.2) | `sudo nmap -sN 192.168.56.30` | Port Scan, High, details "NULL probes" | | | | |
| TC-02D | Xmas scan (9.2) | `sudo nmap -sX 192.168.56.30` | Port Scan, High, details "Xmas probes" | | | | |
| TC-07B | Decision D3 | Kali trusted (as TC-07) runs TC-04 | Still **Critical** | | | | |
| ST-01 | Speed NFR (Table 12.2) | For TC-02/04/05 read `logs/netwatch.log`: "first attack packet -> trigger packet" + "trigger packet -> alert saved" | detection + 2 s refresh ≤ 10 s | | | | |
| ST-02 | Once per minute (8.5) | arpspoof as TC-04 for 150 s | exactly 3 alerts | | | | |
| ST-03 | Database fields (11.4) | `sqlite3 data/netwatch.db "SELECT * FROM alerts;"` after TC-02 and TC-04 | every column filled as expected | | | | |
| ST-04 | Attack before IDS start | start arpspoof (TC-04), *then* start the IDS | Critical (gateway MAC known) | | | | |

---

## Part C – Results already obtained in the sandbox lab (real tools, real packets)

Final run on 04 Dec 2026, 15:08–15:49 (IST), after all fixes: **25 of 25 checks passed.** Full table with every number: [test_results/sandbox/RESULTS.md](test_results/sandbox/RESULTS.md); evidence (headers-only pcaps, logs, databases, dashboard pages) in `docs/test_results/sandbox/`. These were recorded in the Docker sandbox lab (three isolated network namespaces, no network adapter) – **not** in the VirtualBox lab, so Part A and B above still have to be done.

| ID | Expected | Sandbox result |
|---|---|---|
| TC-01 | packets captured, 3 devices, no alerts | ✅ 3 devices with correct MACs, 0 alerts |
| TC-02 | High, attacker .20 + MAC, target .30, ≤ 10 s | ✅ High after 0.20 s – "21 different ports … (SYN probes)" |
| TC-02A | connect scan → High | ✅ 0.15 s |
| TC-02B | FIN scan → High | ✅ 0.18 s, "(FIN probes)" |
| TC-02C | NULL scan → High | ✅ 0.15 s, "(NULL probes)" |
| TC-02D | Xmas scan → High | ✅ 0.18 s, "(Xmas probes)" |
| TC-03 | UDP scan → Port Scan alert | ✅ High after 7.37 s (0.29 s in an earlier run – Nmap's UDP pace varies) |
| TC-04 | Critical, target .1 | ✅ 0.04 s, attacker IP .20 found from the MAC |
| TC-05 | Medium, target .30 | ✅ 0.05 s |
| TC-06 | 30 min normal use → no alerts | ✅ 0 alerts (230,835 packets on the network) |
| TC-07 | trusted scanner → no alert | ✅ 0 alerts, 1,000 probes ignored as trusted |
| TC-07B | trusted device as gateway → Critical (D3) | ✅ 0.03 s |
| TC-08 | dashboard = database | ✅ 3 alerts (Critical, High, Medium), 3 devices; all 5 checks passed |
| ST-01 | detection + 2 s refresh ≤ 10 s | ✅ worst case 7.37 s + 2 s = 9.37 s |
| ST-02 | 150 s spoofing → exactly 3 alerts | ✅ 3 |
| ST-04 | attack before IDS start → Critical | ✅ 1.0 s after the IDS started |
| ST-05 | ≥ 99% of needed packets analysed (30 min busy traffic) | ✅ 100% (8,182 of 8,182) |
| ST-06 | scan hidden in heavy downloads | ✅ High after 0.16 s; 100% of needed packets |
| LV-01/02/04/05/07/08 | lab checks | ✅ (LV-04 control: 0 packets seen on a normal switch; LV-05: 6 of 6 in hub mode) |
| LAB-SCRIPTS | helper scripts for the VirtualBox session | ✅ |

The same captures are replayed automatically by `tests/test_real_captures.py` (part of the 98 passing tests).
