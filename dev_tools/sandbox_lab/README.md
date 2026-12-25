# Sandbox lab (developer verification tool)

> **Not part of NetWatch IDS** and **not a replacement for the VirtualBox lab** required by the synopsis (section 10). The official test results must come from the VirtualBox lab ([docs/TEST_CASES.md](../../docs/TEST_CASES.md)). You may delete this folder without affecting the system.

## Why it exists

The code was written before the VirtualBox lab existed. To test it with **real packets from the real tools** (`nmap`, `arpspoof`, `tcpdump`) instead of invented data, this tool builds a miniature lab inside one Docker container:

```
container started with --network none  (no network adapter -> cannot reach any real network)
 └── Linux bridge "br0"  (a virtual switch; "hub mode" delivers every frame to every port,
     │                    which is what VirtualBox "Promiscuous Mode: Allow All" does)
     ├── namespace "ids"    192.168.56.1   08:00:27:00:00:01   NetWatch IDS + dashboard
     ├── namespace "kali"   192.168.56.20  08:00:27:3a:9c:11   nmap, arpspoof
     └── namespace "victim" 192.168.56.30  08:00:27:00:00:30   web servers on 80, 8080
```

A network namespace is a separate copy of the Linux network stack – to the programs inside it, it looks like its own computer with its own network card, IP and MAC.

## What it runs

LV-01, LV-02, LV-04, LV-05, LV-07, LV-08 (network checks), TC-01 … TC-08, TC-02A–D (connect/FIN/NULL/Xmas scans), ST-01 (speed), ST-02 (once-per-minute rule), ST-04 (attack already running when the IDS starts), ST-05 (IDS keeps up with traffic). TC-06 runs 30 minutes of normal traffic (web browsing with parallel connections, file downloads, file copies over TCP, pings).

Evidence is written to `docs/test_results/sandbox/`: `RESULTS.md`, `results.json`, `pcaps/` (headers only, `-s 128`), `logs/` (IDS console and log, nmap and arpspoof output, tcpdump statistics), `db/` (the SQLite database of every case), `html/` (the dashboard page at the end of every case).

## How to run (Windows, Docker Desktop running)

```powershell
cd "d:\Netwatch IDS"
docker build -t netwatch-sandbox -f dev_tools/sandbox_lab/Dockerfile .
docker run --rm --privileged --network none `
  -v "d:\Netwatch IDS:/src:ro" -v "d:\Netwatch IDS\dev_tools\sandbox_lab:/lab:ro" `
  -v "d:\Netwatch IDS\docs\test_results\sandbox:/results" `
  -e TC06_MINUTES=30 netwatch-sandbox bash /lab/run_lab.sh
```

`--privileged` is needed to create the virtual switch and namespaces inside the container; `--network none` keeps the container disconnected from every real network. Run a subset with e.g. `-e ONLY="LV TC-02 TC-04"`.

## Differences from the VirtualBox lab

| | VirtualBox lab | Sandbox lab |
|---|---|---|
| Machines | 3 full VMs (Ubuntu, Kali, Ubuntu) | 3 namespaces sharing one Ubuntu 24.04 kernel |
| Promiscuous mode | VirtualBox adapter setting | bridge hub mode (`ageing_time 0`) |
| LV-06 (guest promiscuous mode) | meaningful | not meaningful (virtual veth cards do not filter by MAC) |
| LV-09 (Wireshark observation) | done by hand | pcaps saved automatically; open them in Wireshark |
| Attack tools | Kali's nmap / arpspoof | Ubuntu 24.04's nmap / arpspoof (same programs) |
