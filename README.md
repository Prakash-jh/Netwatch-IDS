# NetWatch IDS

**A Simple Intrusion Detection System that Sniffs Packets and Flags Anomalies like Port Scans or ARP Spoofing**

Diploma in Computer Science and Engineering project, Government Polytechnic Tumkur.
Educational tool – use it **only** inside your own isolated VirtualBox lab network.

---

## What it does

NetWatch IDS watches the packets on a small network and raises an alert when it sees one of two common attacks:

| Attack | Rule (synopsis Table 9.3) | Alert level |
|---|---|---|
| **Port scan** | One source IP contacts **more than 20 different ports within 10 seconds** | High |
| **ARP spoofing** | An ARP reply gives a **different MAC address** for a known IP | **Critical** if the IP is the gateway (router), otherwise **Medium** |

Every alert is printed in the terminal, saved in an SQLite database and shown on a web dashboard that refreshes every 2 seconds. The same alert from the same attacker is recorded at most once per minute.

```
Lab network ──► Packet Capture (Scapy) ──► Packet Reader ──► Detection Engine ─┬─► Port Scan Detector ─┐
                                                                               └─► ARP Spoof Detector ─┤
                        Web Dashboard (Flask) ◄── SQLite (alerts, devices) ◄── Alert Module ◄──────────┘
                                                                               └─► terminal message
```

## Project structure

```
app.py                     Main program: starts database, alert module, detection engine, capture, dashboard
config.py                  Settings file: interface, gateway, trusted devices, limits (synopsis 9.3, FR-07)
requirements.txt           Python packages (Scapy, Flask, pytest)
capture/sniffer.py         Module 1 - Packet Capture: Scapy AsyncSniffer in a background thread
packet_reader/reader.py    Module 2 - Packet Reader: extracts IPs, MACs, ports, flags, ARP fields (no payload)
detectors/port_scan.py     Module 3 - Port Scan Detector: 10-second sliding window per source IP
detectors/arp_spoof.py     Module 4 - ARP Spoofing Detector: IP -> MAC baseline, gateway = Critical
detectors/trusted.py       Trusted devices list used by both detectors
detectors/engine.py        Detection Engine: connects reader, detectors, device list and alert module
alerts/alert_manager.py    Module 5a - Alert Module: one-minute duplicate suppression, terminal output
database/schema.sql        Module 5b - Database: the two tables (alerts, devices) from synopsis Table 11.1
database/db.py             Database access (SQLite, WAL mode, one connection per thread)
dashboard/routes.py        Module 6 - Web Dashboard (Flask)
templates/dashboard.html   Dashboard page (cards, alerts table, devices table, auto-refresh)
static/css/style.css       Dashboard style
tests/                     Automated tests (unit tests + replay of real recorded attack traffic)
docs/                      Progress tracker, lab setup guide, test cases, report materials, demo guide
lab/kali_attacks.sh        VirtualBox lab helper: runs each test-case attack on Kali (with safety checks)
lab/ids_save_evidence.sh   VirtualBox lab helper: saves alerts, devices, dashboard and log after each case
dev_tools/sandbox_lab/     Developer verification lab (Docker) - NOT part of the system, see its README
data/, logs/               Created at run time (database file, log file)
```

## Installation (Ubuntu IDS VM)

Full lab setup instructions are in [docs/LAB_SETUP.md](docs/LAB_SETUP.md). On the Ubuntu IDS virtual machine:

```bash
# 1. System packages (needs the temporary NAT/internet adapter connected)
sudo apt update
sudo apt install -y python3-venv python3-pip tcpdump git

# 2. Go to the project folder (copied into the VM - see docs/LAB_SETUP.md, task T2.10)
cd ~/NetWatch_IDS

# 3. Private Python environment + packages
python3 -m venv venv
./venv/bin/pip install -r requirements.txt

# 4. Check everything works (no network or sudo needed)
./venv/bin/python -m pytest
```

## Configuration

Edit **`config.py`** – it is the only file you normally change:

| Setting | What to put | How to find it |
|---|---|---|
| `INTERFACE` | Lab network adapter, e.g. `enp0s8` | `ip -br addr` → the adapter with `192.168.56.1` |
| `GATEWAY_IP` | `192.168.56.1` (the IDS VM is the lab gateway) | – |
| `GATEWAY_MAC` | Leave `""` when the IDS VM is the gateway – its own MAC is detected automatically | `ip -br link` |
| `TRUSTED_DEVICES` | Devices to ignore, e.g. `[{"name": "Admin PC", "ip": "192.168.56.40", "mac": "08:00:27:aa:bb:cc"}]` | – |
| `PORT_SCAN_THRESHOLD`, `PORT_SCAN_WINDOW_SECONDS` | `20` and `10` (synopsis defaults) | – |

**Trusted devices** are ignored by both detectors (no port-scan counting, no ARP alert) – **except** that anyone pretending to be the gateway is always reported as Critical.

## Running

```bash
sudo ./venv/bin/python app.py
```

* `sudo` is needed because reading raw network packets requires administrator rights.
* Use `./venv/bin/python` (not just `python`) so the packages from the virtual environment are used.
* Open **http://127.0.0.1:5000** in Firefox on the IDS VM to see the dashboard.
* Press **Ctrl+C** to stop.

Other options:

```bash
sudo ./venv/bin/python app.py --interface enp0s8     # use another adapter
sudo ./venv/bin/python app.py --no-dashboard         # terminal alerts only
./venv/bin/python app.py --pcap saved_capture.pcap   # analyse a saved capture file (testing)
```

Example terminal alert:

```
[HIGH] 2026-12-04 14:32:08 Port Scan | attacker 192.168.56.20 (08:00:27:3a:9c:11) -> target 192.168.56.30 | 21 different ports contacted in 10 seconds (SYN probes); 21 ports on target 192.168.56.30
[CRITICAL] 2026-12-04 14:35:41 ARP Spoofing | attacker 192.168.56.20 (08:00:27:3a:9c:11) -> target 192.168.56.1 | MAC address of 192.168.56.1 (gateway) changed from 08:00:27:00:00:01 to 08:00:27:3a:9c:11; forged ARP reply sent to 192.168.56.30
```

## Testing

```bash
./venv/bin/python -m pytest            # all automated tests
./venv/bin/python -m pytest -v tests/test_real_captures.py   # replay real recorded attacks
```

* Unit tests check every rule exactly (e.g. 20 ports = no alert, 21 = alert).
* `tests/test_real_captures.py` replays traffic recorded while the real `nmap` and `arpspoof` ran.
* The synopsis test cases TC-01 … TC-08 are run in the VirtualBox lab: see [docs/TEST_CASES.md](docs/TEST_CASES.md).

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| `Packet capture needs administrator rights` | Run with `sudo ./venv/bin/python app.py` |
| `ModuleNotFoundError: No module named 'scapy'` | You ran `sudo python app.py`. Use `sudo ./venv/bin/python app.py` |
| `Network interface 'enp0s8' was not found` | Run `ip -br addr`, put the correct name in `config.py` → `INTERFACE` |
| `externally-managed-environment` from pip | Use the virtual environment: `./venv/bin/pip install -r requirements.txt` |
| Dashboard shows packets but no alerts during an attack from Kali | The IDS cannot see other machines' traffic: VirtualBox → IDS VM → Settings → Network → Adapter 2 → Promiscuous Mode = **Allow All**, then restart the VM (lab check LV-05) |
| `Address already in use` (port 5000) | NetWatch IDS is already running in another terminal; stop it with Ctrl+C |
| `Capture filter ... could not be used` warning | Install tcpdump: `sudo apt install tcpdump` (the IDS still works without it) |
| `attempt to write a readonly database` | The database was created by `sudo`; keep starting the IDS with `sudo` |

Detailed logs are written to `logs/netwatch.log`.

## Documentation

| Document | Contents |
|---|---|
| [docs/PROGRESS.md](docs/PROGRESS.md) | 16-week schedule with dates, status of every phase, bugs found and fixed |
| [docs/REQUIREMENTS_CHECKLIST.md](docs/REQUIREMENTS_CHECKLIST.md) | Every synopsis section → where it is implemented → how it is proven |
| [docs/LAB_SETUP.md](docs/LAB_SETUP.md) | VirtualBox lab: VMs, network, IP addresses, lab checks LV-01 … LV-09 |
| [docs/TEST_CASES.md](docs/TEST_CASES.md) | Test procedures TC-01 … TC-08 (+ supplementary), sandbox results, blank VirtualBox columns |
| [docs/FINAL_TESTING_SESSION.md](docs/FINAL_TESTING_SESSION.md) | Step-by-step plan for the official VirtualBox testing session |
| [docs/REPORT_MATERIALS.md](docs/REPORT_MATERIALS.md) | Architecture, DFD, flowchart, database, design decisions, WBS, Gantt, roles, risks, ethics, limitations |
| [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md) | Live demonstration script and likely examiner questions |
| [docs/test_results/sandbox/RESULTS.md](docs/test_results/sandbox/RESULTS.md) | Results with real Nmap/arpspoof traffic in the sandbox lab (25 of 25 passed) |

## Limitations (synopsis section 19)

Detects only port scans and ARP spoofing; a scan slower than 21 ports per 10 seconds is not detected; it only alerts and never blocks; it cannot read encrypted traffic (and never reads message contents at all); it is meant for a small network. IPv6 traffic and ARP *requests* are not checked. ACK/Window/Maimon scans and single-port sweeps across many hosts are not detected. A device on the trusted list is a deliberate blind spot. Full list: [docs/REPORT_MATERIALS.md](docs/REPORT_MATERIALS.md).

## Ethics

All attacks are run only inside the private VirtualBox network on the team's own laptop – never on a college, home or any other network. Only packet header details (addresses, ports, flags) are read; message contents are never read or stored. The project follows the Information Technology Act, 2000 and is for learning and defence only.
