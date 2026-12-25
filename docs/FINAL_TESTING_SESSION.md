# NetWatch IDS – Final Testing Session Plan

The code, documentation and sandbox testing are complete. What remains is the **official** testing in the VirtualBox lab required by the synopsis (sections 10 and 16). This file is the exact plan for that session.

**Total time:** preparation about 3–4 hours (can be done alone, spread over days) + session about 4 hours.

---

## Part 0 – Preparation (before the session, on your laptop)

| # | Task | Guide | Done when |
|---|---|---|---|
| P1 | Download Ubuntu 24.04 Desktop ISO and the Kali VirtualBox image to `D:\ISOs\` | [LAB_SETUP.md](LAB_SETUP.md) T2.1 | files present |
| P2 | Install VirtualBox 7.x, machine folder `D:\VirtualBoxVMs` | T2.1 | VirtualBox opens |
| P3 | Create the IDS VM (3 GB RAM, Adapter 2 = Internal `netwatch-lab`, **Promiscuous: Allow All**) and install `python3-venv python3-pip tcpdump git wireshark` | T2.2 | VM boots |
| P4 | Create Kali VM (Adapter 2 = `netwatch-lab`), check `which nmap arpspoof` | T2.3 | both found |
| P5 | Create the Victim VM (Ubuntu Desktop, Adapter 2 = `netwatch-lab`) | T2.4 | VM boots |
| P6 | Static IPs .1 / .20 / .30 with `nmcli` | T2.5 | `ip -br addr` correct on all |
| P7 | Copy the project into the IDS VM, create the venv, `./venv/bin/python -m pytest` → all pass | T2.10 | tests pass inside the VM |
| P8 | In the IDS VM: `sudo apt install -y sqlite3 openssh-server` (for TC-06 file copies and the demo) | – | installed |
| P9 | Disconnect Adapter 1 (NAT) on all three VMs | T2.5 | `ping 8.8.8.8` fails |

If anything in P1–P9 fails, stop and send me the exact error text and the step number.

## Part 1 – Windows checks (15 min, start of the session)

In VS Code's terminal in `D:\Netwatch IDS`:

```powershell
.\venv\Scripts\python.exe -m pytest -v
```
Expected: **all tests pass**, including `tests/test_real_captures.py` (real Nmap/arpspoof traffic recorded in the sandbox lab).

```powershell
.\venv\Scripts\python.exe app.py --pcap tests\captures\TC-08.pcap --db data\replay.db
```
Open http://127.0.0.1:5000 → the dashboard shows 3 alerts (High, Critical, Medium) and 3 devices from real recorded traffic. Ctrl+C to stop. (Delete `data\replay.db` afterwards.)

## Part 2 – Lab verification LV-01 … LV-09 (45 min)

Follow the table in [LAB_SETUP.md](LAB_SETUP.md) section T2.6–T2.9 in order. Write *expected / actual / pass* into the "Lab verification results" table of [PROGRESS.md](PROGRESS.md) and take a screenshot of each. **Do not continue to Part 3 unless LV-02, LV-05 and LV-07 pass** – without them every attack test would fail for a lab reason, not a program reason.

## Part 3 – Get the helper script onto Kali (5 min)

On the IDS VM, in the project folder:
```bash
python3 -m http.server 8000      # leave running for a minute
```
On Kali:
```bash
curl -O http://192.168.56.1:8000/lab/kali_attacks.sh && chmod +x kali_attacks.sh
sudo ./kali_attacks.sh list
```
Stop the web server on the IDS VM (Ctrl+C). The script refuses to run if Kali can reach the internet or does not have 192.168.56.20 – that is the safety check working.

## Part 4 – Test cases (about 2.5 hours)

Use **three terminals**: IDS-1 (NetWatch IDS), IDS-2 (evidence), Kali. Firefox on the IDS VM shows http://127.0.0.1:5000.

**The loop for every attack case and every run (run = 1, 2, 3):**

```bash
# IDS-1: fresh start
cd ~/NetWatch_IDS && sudo rm -f data/netwatch.db* && sudo ./venv/bin/python app.py
# Kali: the attack
sudo ./kali_attacks.sh TC-02
# IDS-2: save the evidence (after the attack finished)
cd ~/NetWatch_IDS && sudo ./lab/ids_save_evidence.sh TC-02-run1
# IDS-1: Ctrl+C
```

| Order | Case | Kali command | Expected | Runs | Time |
|---|---|---|---|---|---|
| 1 | TC-01 | `ping -c 2 192.168.56.30; ping -c 2 192.168.56.1` (Victim also pings .1) | 3 devices, 0 alerts | 3 | 10 min |
| 2 | TC-02 | `sudo ./kali_attacks.sh TC-02` | High Port Scan, attacker .20, target .30 | 3 | 10 min |
| 3 | TC-02A–D | `… TC-02A`, `TC-02B`, `TC-02C`, `TC-02D` | High Port Scan; details name the probe type | 3 each | 30 min |
| 4 | TC-03 | `… TC-03` | High Port Scan (UDP probes) | 3 | 15 min |
| 5 | TC-04 | `… TC-04` | **Critical** ARP Spoofing, target .1, attacker .20 | 3 | 10 min |
| 6 | TC-05 | `… TC-05` | **Medium** ARP Spoofing, target .30 | 3 | 10 min |
| 7 | ST-02 | `… ST-02` (150 s) | exactly 3 Critical alerts | 1 | 5 min |
| 8 | ST-04 | `… ST-04`, then start the IDS **while** it runs | Critical | 1 | 3 min |
| 9 | TC-07 | Put Kali in `TRUSTED_DEVICES` (see TEST_CASES.md), restart IDS, `… TC-02`; then `… TC-04` (= TC-07B) | scan: no alert; gateway spoof: still Critical | 1 + 1 | 10 min |
| 10 | TC-07 control | Remove Kali from the list, restart, `… TC-02` | High alert again | 1 | 3 min |
| 11 | TC-08 | One session: `… TC-02`, wait 10 s, `… TC-04`, `… TC-05`; check dashboard vs `sqlite3 data/netwatch.db "SELECT level, COUNT(*) FROM alerts GROUP BY level;"`; screenshot | cards = database; all rows; refresh ≤ 2 s | 1 | 10 min |
| 12 | TC-06 | No attack: Victim browses `http://192.168.56.1:8000` (start `python3 -m http.server 8000` in a folder with some files on the IDS VM), downloads files, `scp` files to the IDS VM, pings; Kali browses too. **30 minutes.** | 0 alerts | 1 | 35 min |

**ST-01 (speed)** comes from the saved `netwatch.log` files: every "Alert #… recorded" line shows *first attack packet → trigger packet* and *trigger packet → alert saved*. Both added together plus 2 s refresh must be ≤ 10 s.

## Part 5 – Record and finish (30 min)

1. Fill **Part A and Part B** of [TEST_CASES.md](TEST_CASES.md) from the evidence folders (`docs/test_results/vbox/<case>-runN/alerts.txt`).
2. Screenshots for the report (save into `docs/screenshots/`): VirtualBox network settings of each VM; LV-05 tcpdump; Wireshark for each scan type (LV-09); terminal with alerts; dashboard after TC-08; `sqlite3` output; TC-07 config + "no alert".
3. Copy `docs/test_results/vbox/` back to Windows (shared folder without *Read-only*, or USB stick).
4. Update the status columns in [PROGRESS.md](PROGRESS.md) and [REQUIREMENTS_CHECKLIST.md](REQUIREMENTS_CHECKLIST.md) from "sandbox-verified" to "VirtualBox-verified".
5. `git add -A && git commit -m "VirtualBox test results"` (first commit: see README).

## If a test fails

Do not change thresholds to make a test pass (the plan forbids it). Save the evidence folder and send me: the case ID, `alerts.txt`, the last 30 lines of `logs/netwatch.log` and what Kali printed. Common causes: Promiscuous Mode not *Allow All* (redo LV-05), wrong `INTERFACE` (packet counter stays 0), two VMs with the same MAC (LV-01), NAT adapter still connected (the Kali script refuses to run).
