# NetWatch IDS – Live Demonstration Guide (WBS 6.2, Week 16: 19–25 Mar 2027)

A 10–12 minute live demo for the examiners. Rehearse it at least twice in the VirtualBox lab.

## Before the examiners arrive (15 minutes earlier)

1. Start the three VMs: **NetWatch-IDS**, **Kali-Attacker**, **Victim**.
2. On all three: **Devices → Network → untick Adapter 1** (internet off). On Kali run `ping -c 2 8.8.8.8` → must fail (LV-02). *Say this out loud during the demo – it shows the ethics rule.*
3. IDS VM, terminal 1 – start with a fresh database so the counters start at zero:
   ```bash
   cd ~/NetWatch_IDS
   sudo rm -f data/netwatch.db*
   sudo ./venv/bin/python app.py
   ```
4. IDS VM: open Firefox at **http://127.0.0.1:5000**, place it next to the terminal.
5. Kali: open two terminals. Victim: open Firefox (any page on 192.168.56.1:8000 if you started a test web server – optional).
6. Have screenshots of the LV-05 result and the test-case table ready as a backup in case something fails.

## Demo script

| Time | Who / where | Action | What to say / show |
|---|---|---|---|
| 0:00 | Slides | Problem + architecture (Figure 11.1) | "Nobody watches traffic inside small networks. NetWatch IDS sniffs packets and flags two attacks." |
| 1:30 | IDS terminal | Point at the start-up banner | Rules, gateway MAC detected automatically, dashboard address |
| 2:00 | Kali | `ping -c 2 192.168.56.30` and `ping -c 2 192.168.56.1` | Dashboard → **Devices detected = 3** within 2 s (TC-01). "Device list = first MAC seen for each IP." |
| 3:00 | Kali | `sudo nmap -sS 192.168.56.30` | Terminal: **[HIGH] Port Scan** line within a second. Dashboard: card + table row, attacker IP and MAC, target, "21 different ports contacted in 10 seconds" (TC-02) |
| 4:30 | Explain | Run `sudo nmap -sS 192.168.56.30` again immediately | No new row – "the same alert from the same attacker is shown only once per minute" (section 8.5); status strip "Repeats suppressed" increases |
| 5:30 | Kali | `sudo nmap -sX -p 1-100 192.168.56.30` *(more than 1 minute after step 3)* | New High alert, details say **Xmas probes** – "all scan types of Table 9.2 use the same counting rule" |
| 6:30 | Kali | `sudo arpspoof -i eth1 -t 192.168.56.30 192.168.56.1` (let it run 10 s, then Ctrl+C) | **[CRITICAL] ARP Spoofing**: "Kali told the victim that the router's IP is at Kali's MAC" – old and new MAC in details, attacker IP found from the MAC (TC-04) |
| 8:00 | Kali | `sudo arpspoof -i eth1 -t 192.168.56.1 192.168.56.30` (10 s) | **Medium** alert – a normal device was impersonated, not the router (TC-05) |
| 9:00 | IDS terminal 2 | `sqlite3 data/netwatch.db "SELECT alert_id, alert_time, alert_type, level, attacker_ip, target_ip FROM alerts;"` | Alerts are stored permanently in SQLite (two tables, Table 11.1). (Install once with `sudo apt install sqlite3`.) |
| 9:45 | Editor | Show `config.py`: threshold 20, window 10, `TRUSTED_DEVICES` | "Limits and trusted devices are changed in the settings file" (FR-07) |
| 10:30 | Slides | Test results table, limitations, future scope | Honest limitations: slow scans, only two attacks, alerts only |

## If something goes wrong

| Symptom | Quick fix during the demo |
|---|---|
| No alerts appear but the packet counter rises | Promiscuous Mode not "Allow All" on the IDS VM's Adapter 2 – show the LV-05 screenshot and explain; fix after the demo |
| Packet counter stays at 0 | Wrong `INTERFACE` – stop (Ctrl+C), `ip -br addr`, restart with `--interface enp0s8` |
| `arpspoof: couldn't arp for host` | Victim not reachable – `ping 192.168.56.30` from Kali first |
| Dashboard does not change | Wait 2 s (auto-refresh) or press F5; check the terminal is still running |

## Likely examiner questions – suggested answers

* **Why more than 20 ports in 10 seconds?** A normal program talks to one or a few ports of a computer (web 80/443, SSH 22). Nmap checks 1000 ports in about a second. 20 in 10 seconds is far above normal use and far below a scan. It is a setting in `config.py`.
* **Why does a web server answering many users not look like a scan?** We count only packets that *start* a conversation or probe a port: TCP packets without the ACK flag, and UDP. Every reply carries ACK.
* **Can it detect FIN/NULL/Xmas scans?** Yes – those probes have no ACK flag, so they are counted like SYN probes. The alert details name the probe type.
* **Why is gateway spoofing Critical?** If the router is impersonated, *all* traffic of the victim to the outside world passes through the attacker.
* **What if the attacker spoofs before the IDS starts?** For the gateway, the IDS knows the real MAC (it reads its own adapter, or the configured `GATEWAY_MAC`), so it is still detected. For other devices the first MAC seen is trusted – a known limitation.
* **Does it read passwords or messages?** No. The packet reader has no field for message contents; only addresses, ports and flags are used (privacy requirement).
* **Why not Snort?** Snort is powerful but complex; NetWatch IDS is small, readable, has a dashboard, and was built to learn how detection works (Table 6.1).
* **What would you add next?** Ping sweep / SYN flood detection, e-mail alerts, automatic blocking (synopsis section 20).
