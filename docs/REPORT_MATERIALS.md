# NetWatch IDS – Project Report Materials

Material for the final project report (WBS 6.1, weeks 13–15). Chapter numbers follow the synopsis so text can be reused. Diagrams are given as text so they always match the code; redraw them in the same tool used for the synopsis figures. Test results are in [TEST_CASES.md](TEST_CASES.md).

---

## 1. Implementation summary

| Synopsis module | Implemented in | Main class / function | Input → Output |
|---|---|---|---|
| 8.1 Packet Capture | `capture/sniffer.py` | `PacketCapture` (Scapy `AsyncSniffer` in a background thread, promiscuous mode, `store=False`, kernel capture filter, 16 MB buffer) | network adapter → raw packet |
| 8.2 Packet Reader | `packet_reader/reader.py` | `parse_packet()` → `PacketInfo` | raw packet → header fields only (no payload field exists) |
| 8.3 Port Scan Detection | `detectors/port_scan.py` | `PortScanDetector` | `PacketInfo` (TCP/UDP) → `Alert` (High) or nothing |
| 8.4 ARP Spoofing Detection | `detectors/arp_spoof.py` | `ArpSpoofDetector` | `PacketInfo` (ARP) → `Alert` (Critical/Medium) or nothing |
| (links modules) | `detectors/engine.py` | `DetectionEngine` | every packet → detectors + device list → Alert Module |
| 8.5 Alert and Database | `alerts/alert_manager.py`, `database/db.py`, `database/schema.sql` | `AlertManager`, `Database` | `Alert` → terminal line + `alerts` row (once per minute per attacker/target) |
| 8.6 Web Dashboard | `dashboard/routes.py`, `templates/dashboard.html`, `static/css/style.css` | `create_app()` | database → one HTML page, auto-refresh 2 s |
| 9.3 Settings file | `config.py` | – | limits, gateway, trusted devices |

Technology used (synopsis Table 13.2): Python 3, Scapy 2.8.0, Flask 3.1.3, HTML + CSS, SQLite (Python built-in `sqlite3`), pytest 9.2.0 for automated tests. No other technology is part of the system.

## 2. System architecture (Figure 11.1, updated)

```
                 Lab Network (VirtualBox internal network "netwatch-lab")
                                    │ network packets
                                    ▼
                 ┌──────────────────────────────────────┐        ┌───────────────────┐
                 │ Packet Sniffer (Scapy, background)   │        │ config.py         │
                 └──────────────────┬───────────────────┘        │ limits, gateway,  │
                                    ▼                            │ trusted devices   │
                 ┌──────────────────────────────────────┐        └─────────┬─────────┘
                 │ Packet Reader (IP, MAC, port, flags, │                  │ settings
                 │ ARP fields - no message contents)    │                  │
                 └──────────────────┬───────────────────┘                  │
                                    ▼                                      │
                 ┌──────────────────────────────────────┐◄─────────────────┘
                 │ Detection Engine (+ device list)     │
                 └───────┬──────────────────────┬───────┘
                         ▼                      ▼
              ┌────────────────────┐  ┌────────────────────┐
              │ Port Scan Detector │  │ ARP Spoof Detector │
              └─────────┬──────────┘  └─────────┬──────────┘
                        └──────────┬────────────┘
   ┌──────────────┐     ┌──────────▼───────────┐     ┌────────────────────┐
   │ Console      │◄────│ Alert Module         │────►│ SQLite Database    │
   │ message      │     │ (1 per minute rule)  │     │ alerts, devices    │
   └──────────────┘     └──────────────────────┘     └─────────┬──────────┘
                                                               ▼
                                              ┌────────────────────────────┐
                                              │ Web Dashboard (Flask)      │
                                              └────────────────────────────┘
```

Changes from the synopsis figure: (1) `config.py` is shown feeding the detectors; (2) the Detection Engine box links the reader to both detectors and records devices; (3) the dashboard reads only from the database (the synopsis also drew an arrow from the Alert Module – in the implementation the alert reaches the dashboard through the database).

## 3. Data Flow Diagram – Level 0 (Figure 11.2)

Unchanged; it matches the implementation:

```
 ┌───────────┐  network packets (TCP, UDP, ARP, other IPv4)  ╭──────────────────╮  settings (limits, trusted devices)  ┌───────────────┐
 │ Monitored │ ─────────────────────────────────────────────►│ 0.0              │◄──────────────────────────────────── │ Administrator │
 │ Network   │                                               │ NetWatch IDS     │ ────────────────────────────────────►│               │
 └───────────┘                                               │ (Sniff & Detect) │  alerts on terminal and dashboard     └───────────────┘
                                                             ╰────────┬─────────╯
                                                    alerts / known    │ ▲
                                                    devices           ▼ │
                                                          ┌────┬────────────────┐
                                                          │ D1 │ SQLite Database│
                                                          └────┴────────────────┘
```

## 4. Detection flowchart (Figure 11.3, updated)

New decision boxes compared with the synopsis are marked **(new)**.

```
                         ┌──────────────────────┐
                         │ Start: capture packet │
                         └──────────┬───────────┘
                                    ▼
                         ┌──────────────────────┐
                ┌───────►│ Read packet details  │◄──────────────────────────────────────┐
                │        └──────────┬───────────┘                                       │
                │                   ▼                                                   │
                │            ◇ Packet type? ◇──── other IPv4 (ping…) ── save new device ─┤
                │       TCP/UDP │         │ ARP                                          │
                │               ▼         ▼                                              │
                │ ◇ From trusted device? ◇ (new)      ◇ ARP reply? ◇ ── No ── save new device
                │   Yes ──► ignore        │No                 │Yes                       │
                │                         ▼                   ▼                          │
                │ ◇ Probe? TCP without ACK/RST, ◇ (new)   Find saved MAC for sender IP   │
                │   or UDP not from a service    │        (configured gateway MAC first) │
                │   port, not broadcast          │                   ▼                   │
                │   No ──► back                  │Yes      ◇ MAC address changed? ◇ ─ No (save new device)
                │                                ▼                   │Yes
                │ Note destination port + IP for the sender           ▼
                │ (last 10 seconds; older entries removed)   ◇ Is it the gateway? ◇
                │                                ▼           Yes │          │ No
                │ Count how many different ports were contacted  │          ▼
                │                                ▼               │  ◇ Trusted device? ◇ (new)
                └─── No ── ◇ More than 20 ports in 10 seconds? ◇ │   Yes ► ignore │ No
                                                 │Yes            ▼                ▼
                                                 │        Critical alert    Medium alert
                                                 ▼               │                │
                                   Port Scan alert (High)        │                │
                                                 └──────┬────────┴────────────────┘
                                                        ▼
                               ◇ Same alert from same attacker in the last 60 s? ◇ (new)
                                     Yes ► suppress          │ No
                                                             ▼
                                  Raise alert: print on screen + save in database
                                                             ▼
                                          Show alert on dashboard (within 2 s)
```

## 5. Detection techniques as implemented (synopsis section 9)

### 5.1 Port scan detection

* **Window:** for each source IP, a time-ordered list of `(time, destination IP, destination port, probe type)`; entries older than 10 s are removed every time a packet arrives (sliding window). Counters are updated incrementally, so each packet costs constant time.
* **Rule:** number of **different destination ports** for that source in the window **> 20** → alert (Table 9.3). The alert fires on the 21st different port, so `details` shows the count at the moment of detection (e.g. "21 different ports …"), not the final total of the scan.
* **Which packets count (probes):**

| Scan (Table 9.2) | Nmap | Probe packet | Counted because |
|---|---|---|---|
| TCP SYN | `-sS` | SYN | TCP without ACK |
| TCP connect | `-sT` | SYN (first packet of the handshake) | TCP without ACK |
| UDP | `-sU` | UDP datagram | UDP, not from a service port |
| FIN | `-sF` | FIN | TCP without ACK |
| NULL | `-sN` | no flags | TCP without ACK |
| Xmas | `-sX` | FIN + PSH + URG | TCP without ACK |

* **Not counted (prevents false alarms):** TCP packets with ACK (all normal conversation traffic and server replies), TCP RST (a refusal is a reply, never a probe), UDP packets *from* DNS/DHCP/NTP/NetBIOS/mDNS ports (service replies), packets to broadcast/multicast addresses, packets from trusted devices.
* **Alert content:** attacker IP and MAC, target = destination that received the most different ports, details = number of ports, probe types, number of other hosts probed.

### 5.2 ARP spoofing detection

* **Baseline:** `devices` table = first MAC seen for each IP in the lab subnet, learned from ARP packets **and** all other IPv4 packets (so a device that has only pinged is already protected). Loaded at start-up, so it survives a restart.
* **Gateway:** if `GATEWAY_MAC` is set it is always used; if empty and the IDS machine itself owns `GATEWAY_IP` (our lab design), the IDS reads its own adapter MAC at start-up. A wrong MAC is never learned for the gateway.
* **Rule:** ARP **reply** whose sender MAC differs from the saved MAC → alert. Gateway → **Critical**, other device → **Medium** (Table 10.2). The saved MAC is never overwritten, so a continuing attack keeps being reported once per minute.
* **Alert content:** attacker MAC = MAC in the forged reply; attacker IP = the IP that normally uses that MAC ("Unknown" if never seen); target = the impersonated IP; details = old MAC, new MAC and the computer the forged reply was sent to.
* **Trusted devices** are ignored, **except** anyone claiming the gateway IP (decision D3).

### 5.3 Duplicate suppression (section 8.5)

Alerts are "the same" when type, attacker (IP for port scans, MAC for ARP spoofing) and target are equal. Such an alert is recorded only if the previous recorded one is at least 60 s older. Expected for 150 s of continuous spoofing: 3 alerts (0 s, 60 s, 120 s) – real-traffic result: exactly 3 alerts (sandbox test ST-02).

## 6. Database design (Table 11.1) – exactly two tables

```sql
CREATE TABLE alerts (
    alert_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_time   DATETIME NOT NULL,          -- 'YYYY-MM-DD HH:MM:SS', shown as DD-MM-YYYY HH:MM:SS
    alert_type   TEXT NOT NULL CHECK (alert_type IN ('Port Scan', 'ARP Spoofing')),
    level        TEXT NOT NULL CHECK (level IN ('Medium', 'High', 'Critical')),
    attacker_ip  TEXT, attacker_mac TEXT, target_ip TEXT, details TEXT
);
CREATE TABLE devices (
    ip_address TEXT PRIMARY KEY, mac_address TEXT NOT NULL, first_seen DATETIME NOT NULL
);
```

SQLite runs in WAL mode with one connection per thread, so the capture thread can write while the dashboard reads. `alert_time` is the capture time of the packet that triggered the alert.

## 7. Implementation decisions (for the report's "design decisions" section)

| # | Decision | Reason | Status |
|---|---|---|---|
| 1 | Count only TCP packets **without ACK**, plus UDP | Catches all 6 scan types in Table 9.2; ignores normal replies | Approved (D6) |
| 2 | Also skip TCP **RST** packets | RST is always a reply ("refused"); scanners' own RSTs repeat already-counted ports | Implementation detail of D6 |
| 3 | Skip UDP from service ports and broadcast/multicast traffic | Prevents false alarms from DNS/DHCP/mDNS | Approved in plan |
| 4 | Target IP = most-probed destination | Table 11.1 has one target field | Approved in plan |
| 5 | `devices` table doubles as the ARP baseline and is reloaded at start-up | Table 11.1 "Saved MAC address for this IP" | Approved in plan |
| 6 | Learn devices from **all IPv4 packets** (e.g. ping), not only TCP/UDP/ARP | **Found with real traffic:** a gateway that had only been pinged was unknown, so the attacker's first forged reply was trusted and the alert pointed at the real gateway | Fix after testing |
| 7 | IDS reads its **own MAC** when it is the gateway and `GATEWAY_MAC` is empty | Same finding; with decision D1 the gateway MAC is known for certain | Fix after testing |
| 8 | `--pcap` option to analyse a saved capture file | Repeatable tests with real recorded attack traffic (Wireshark/tcpdump files) | Testing aid |
| 9 | Dashboard auto-refresh with an HTML `<meta refresh>` tag (no JavaScript) | Keeps the frontend to HTML + CSS (Table 13.2) | Approved in plan |
| 10 | Capture filter passes only ARP, non-TCP IPv4, and TCP **without ACK/RST** to Python | **Found with real traffic (ST-05):** during 30 min of heavy downloads the IDS analysed only 25.9% of packets with filter `arp or ip`; the detectors never use TCP packets carrying ACK, so the kernel now drops them → 100% of needed packets analysed | Fix after testing |
| 11 | 16 MB capture buffer (`SO_RCVBUFFORCE`, needs sudo) | **Found with real traffic (ST-06):** an Nmap burst of ~1000 probes in 0.2 s overflowed the default ~200 KB buffer (only 36% of the needed packets analysed). With 16 MB: 100% analysed in every run | Fix after testing |
| 12 | Dashboard refresh 2 s instead of 5 s | **Found with real traffic (ST-01):** an Nmap UDP scan reached 21 ports only after 7.4 s (Nmap slows down when the victim limits its "port closed" replies; 0.3 s in another run). 7.4 s + 5 s refresh = 12.4 s would break the 10-second requirement; 7.4 s + 2 s = 9.4 s meets it. Still "every few seconds" (section 8.6) | Changed after testing |
| 13 | Log file falls back to screen-only if not writable | Found on a clean Ubuntu: a log created by an earlier `sudo` run made a later non-sudo run crash | Fix after testing |

## 8. Work Breakdown Structure (Figure 14.1) – status

| WBS | Work package | Status (04 Dec 2026) |
|---|---|---|
| 1.0 | 1.1 Topic · 1.2 Team roles · 1.3 Synopsis | ✅ Done |
| 2.0 | 2.1 Learn TCP/IP, ARP, Scapy · 2.2 VirtualBox lab · 2.3 Study attacks in Wireshark | 2.1 started; 2.2–2.3 need the team's laptop ([LAB_SETUP.md](LAB_SETUP.md)) |
| 3.0 | 3.1 Sniffer + reader · 3.2 Port scan detector · 3.3 ARP detector | ✅ Code complete, unit-tested, verified with real traffic in the sandbox lab; VirtualBox verification pending |
| 4.0 | 4.1 Alert module · 4.2 SQLite · 4.3 Flask dashboard | ✅ Code complete and tested; VirtualBox verification pending |
| 5.0 | 5.1 Nmap/arpspoof tests · 5.2 Normal traffic · 5.3 Fix errors | Sandbox runs done; official VirtualBox runs pending |
| 6.0 | 6.1 Report · 6.2 Presentation · 6.3 Submission | Materials prepared (this file, [DEMO_GUIDE.md](DEMO_GUIDE.md)) |

## 9. Schedule (Figure 14.2) with dates – Week 1 = 04 Dec 2026

```
Task                                 Weeks  Dates                    1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16
Project planning and synopsis        1-2    04 Dec - 17 Dec 2026     ███
Study of networks and Scapy          2-4    11 Dec - 31 Dec 2026       █████
VirtualBox lab setup                 3-4    18 Dec - 31 Dec 2026         ███
System design                        4-5    25 Dec - 07 Jan 2027           ███
Packet sniffer and reader            5-7    01 Jan - 21 Jan 2027             █████
Port scan detector                   7-9    15 Jan - 04 Feb 2027                 █████
ARP spoofing detector                8-10   22 Jan - 11 Feb 2027                   ██████
Alert module, database, dashboard    10-12  05 Feb - 25 Feb 2027                       ████████
Testing and fixing                   12-14  19 Feb - 11 Mar 2027                              ████████
Report writing                       13-15  26 Feb - 18 Mar 2027                                 ████████
Presentation and final submission    16     19 Mar - 25 Mar 2027                                        ██
```

The code for weeks 5–12 is already written and tested, so those weeks can be used to **understand, review and present** each module (each member explains their own module) and for the official VirtualBox testing, which leaves extra time in the schedule (risk "delay in development", Table 14.2).

## 10. Team roles (Table 14.1) mapped to the implementation

| Member | Role | Owns (explains in viva) | Tests owned |
|---|---|---|---|
| Member 1 | Team leader | `capture/`, `packet_reader/`, `detectors/engine.py`, **`alerts/` (decision D4)**, `app.py`, `config.py`, Git | TC-01, integration |
| Member 2 | Port scan detection | `detectors/port_scan.py`, `tests/test_port_scan.py` | TC-02, TC-02A–D, TC-03, TC-07 |
| Member 3 | ARP spoofing detection | `detectors/arp_spoof.py`, `detectors/trusted.py`, `tests/test_arp_spoof.py` | TC-04, TC-05, ST-02, ST-04 |
| Member 4 | Lab and testing | VirtualBox lab ([LAB_SETUP.md](LAB_SETUP.md)), LV-01–LV-09, [TEST_CASES.md](TEST_CASES.md), screenshots | TC-06, ST-01 |
| Member 5 | Dashboard and database | `database/`, `dashboard/`, `templates/`, `static/`, report compilation | TC-08, ST-03 |

## 11. Risk assessment (Table 14.2) – how each risk was handled

| Risk | What was done |
|---|---|
| False alarms from normal traffic | No-ACK/no-RST probe rule, UDP service-port rule, trusted list; TC-06 result: 0 alerts in 30 minutes of busy normal traffic (230,835 packets) |
| IDS cannot see other machines' packets | LV-04/LV-05 control experiment (sandbox: switch 0 packets vs hub 6 packets); VirtualBox repeat pending |
| Laptop too slow for 3 VMs | 16 GB RAM laptop: IDS 3 GB, Kali 2 GB, Victim 2 GB; VMs stored on D: |
| Attack tools used outside the lab | Internal network only; NAT disconnected and LV-02 before every session; sandbox lab has no network adapter at all |
| Delay in development | Code finished early; weekly exit criteria in [PROGRESS.md](PROGRESS.md) |
| *Added:* trusting a forged MAC first | Found in testing; fixed (decisions 6, 7); remaining cases listed under limitations |

## 12. Ethical considerations (section 17)

* All attacks run only inside the private network (VirtualBox `netwatch-lab`; during development, a Docker container with **no** network adapter). Never on the college, home or any other network.
* NetWatch IDS reads only header details (addresses, ports, flags). There is no field for message contents anywhere in the program or database. Test captures were saved with tcpdump `-s 128` (headers only).
* Follows the Information Technology Act, 2000; used only for learning and defence.

## 13. Expected outcome (section 18) – evidence

A working Python program that captures packets, detects port scans and ARP spoofing within a few seconds (measured in the sandbox lab: 0.15–0.20 s for TCP scans, 0.03–0.05 s for ARP spoofing, 7.37 s for the Nmap UDP scan), prints alerts, saves them in SQLite and shows them on a web dashboard with the device list. Evidence: [TEST_CASES.md](TEST_CASES.md) and `docs/test_results/`.

## 14. Limitations (section 19, extended with what testing showed)

1. Only two attack types are detected.
2. A slow scan that stays at 20 or fewer different ports per 10 seconds is not detected (e.g. `nmap -T0/-T1`). Nmap's UDP scan is detected, but more slowly (7.37 s measured), because Nmap itself slows down when the victim limits its replies.
3. It only gives alerts; it does not block the attacker.
4. It cannot read encrypted traffic (and by design never reads message contents).
5. Designed for a small network. Scapy processes packets in Python; the capture filter and the 16 MB buffer keep it at 100% of the packets it needs in the sandbox tests (ST-05, ST-06), but a very busy network with many scans at once could still exceed its speed. Without `sudo`-level rights (e.g. inside an unprivileged container) the buffer stays at the system default.
6. ACK, Window and Maimon scans (probes carry ACK) and sweeps of one port across many hosts are not detected.
7. Only IPv4 is monitored; IPv6 traffic is ignored.
8. Only ARP **replies** are checked; spoofing using ARP requests/gratuitous requests is not.
9. **Trust on first use:** for devices other than the gateway, the first MAC seen is trusted; if an attacker spoofs a device before the IDS has ever seen it, the wrong MAC becomes the baseline.
10. A trusted device is a deliberate blind spot; an attacker who copies a trusted MAC is ignored (except for gateway impersonation).
11. The dashboard has no login; it is bound to 127.0.0.1 so only the IDS machine itself can open it.

## 15. Future scope (section 20) – not implemented

Ping sweeps, SYN floods, DNS spoofing; e-mail or mobile alerts; automatic blocking with firewall rules; machine learning to detect unusual traffic. The modular design (one detector = one file, called by the engine) makes these possible additions.
