# NetWatch IDS – VirtualBox Lab Setup Guide (Phase 2, WBS 2.2–2.3)

Owner: **Member 4 (Lab and testing)**. Schedule: weeks 3–4 (18–31 Dec 2026).

This guide builds the private test lab from synopsis section 10 and then **proves by experiment** that the IDS machine can see the other machines' traffic (checks LV-01 … LV-09). Do not start the official test cases until every LV check passes.

```
            VirtualBox Internal Network "netwatch-lab"  (192.168.56.0/24, no internet)
   ┌──────────────────────┐   ┌──────────────────────┐   ┌──────────────────────────┐
   │ NetWatch-IDS         │   │ Kali-Attacker        │   │ Victim                   │
   │ Ubuntu 24.04 Desktop │   │ Kali Linux           │   │ Ubuntu 24.04 Desktop     │
   │ 192.168.56.1 (gateway)│  │ 192.168.56.20        │   │ 192.168.56.30, gw .1     │
   │ Promiscuous: ALLOW ALL│  │ Promiscuous: Deny    │   │ Promiscuous: Deny        │
   └──────────────────────┘   └──────────────────────┘   └──────────────────────────┘
   Adapter 1 = NAT  → ONLY for installing software, cable DISCONNECTED during all tests
   Adapter 2 = Internal Network "netwatch-lab" → the lab
```

> **Safety rule:** attacks are run only on `netwatch-lab`. Before every test session, disconnect every Adapter 1 (NAT) cable and run LV-02.

---

## T2.1 Install VirtualBox (Windows laptop)

1. Download **VirtualBox 7.x – Windows hosts** from https://www.virtualbox.org/wiki/Downloads.
2. Run the installer as administrator and accept the defaults. Your network will disconnect for a few seconds while it installs its network drivers – this is normal. If it asks for the *Microsoft Visual C++ Redistributable*, install that from Microsoft first.
3. Open VirtualBox → **File → Preferences → General → Default Machine Folder** → set **`D:\VirtualBoxVMs`**.
   *Why:* drive C: has only about 9 GB free; three VMs need about 60 GB (synopsis Table 13.1).
4. Put the downloaded images in `D:\ISOs\`:
   * Ubuntu 24.04 LTS Desktop ISO – https://ubuntu.com/download/desktop
   * Kali Linux **VirtualBox** image (`.7z`) – https://www.kali.org/get-kali/#kali-virtual-machines

**Hyper-V note:** this laptop has Windows Hyper-V switched on (Docker Desktop and Windows security features use it). VirtualBox then runs on top of Hyper-V; you may see a small green turtle icon in the VM window status bar and the VMs may feel slower. Try it first. Only if it is unusably slow, ask your guide before switching Hyper-V off (`bcdedit /set hypervisorlaunchtype off` + restart) – that also stops Docker Desktop and WSL from working.

## T2.2 Create the IDS VM (Ubuntu)

1. **New** → Name `NetWatch-IDS`, ISO image = Ubuntu 24.04 Desktop ISO. Tick *Skip Unattended Installation* if you prefer to install by hand.
2. Hardware: **3072 MB RAM, 2 CPUs**. Hard disk: **25 GB**.
3. Install Ubuntu normally (user name e.g. `netwatch`).
4. Power the VM **off**, then **Settings → Network**:

| | Adapter 1 | Adapter 2 |
|---|---|---|
| Enable | ✔ | ✔ |
| Attached to | NAT | **Internal Network** |
| Name | – | **`netwatch-lab`** (type it exactly the same on all three VMs) |
| Advanced → Adapter Type | default | Intel PRO/1000 MT Desktop (default) |
| Advanced → Promiscuous Mode | Deny | **Allow All** |
| Advanced → Cable Connected | ✔ (for now) | ✔ |

*Why "Allow All":* by default the VirtualBox switch delivers a packet only to the VM it is addressed to. "Allow All" makes it also deliver a copy of every packet on `netwatch-lab` to the IDS VM, so it can see Kali → Victim traffic (synopsis section 10). LV-04/LV-05 prove this.

5. Start the VM and install the software (Adapter 1 / internet still connected):

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip tcpdump git wireshark
# Wireshark asks "Should non-superusers be able to capture packets?" -> Yes
sudo usermod -aG wireshark $USER        # log out and in again afterwards
```

## T2.3 Create the Kali attacker VM

1. Extract the Kali `.7z` (use 7-Zip) into `D:\VirtualBoxVMs\`.
2. VirtualBox → **Machine → Add…** → choose the extracted `.vbox` file. Set **2048 MB RAM, 2 CPUs**.
3. **Settings → Network:** Adapter 1 = NAT (temporary). Adapter 2 = **Internal Network `netwatch-lab`**, Promiscuous Mode **Deny**.
4. Start Kali (default login `kali` / `kali`). Check the tools exist:

```bash
which nmap arpspoof         # both must print a path
sudo apt update && sudo apt install -y dsniff     # only if arpspoof is missing
```

## T2.4 Create the Victim VM (Ubuntu Desktop – decision D2)

1. **New** → Name `Victim`, Ubuntu 24.04 Desktop ISO, **2048 MB RAM, 2 CPUs, 25 GB**.
2. **Settings → Network:** Adapter 1 = NAT (temporary). Adapter 2 = **Internal Network `netwatch-lab`**, Promiscuous Mode **Deny**.
3. After installation, install what TC-06 (normal use) needs:

```bash
sudo apt update && sudo apt install -y openssh-client curl
```

> If you ever **clone** a VM instead of creating it, choose *"Generate new MAC addresses for all network adapters"*. Two VMs with the same MAC break ARP and create false alerts (LV-01).

## T2.5 Static IP addresses

Find the lab adapter name on each VM with `ip -br link` – it is the **second** adapter (Ubuntu: usually `enp0s8`; Kali: usually `eth1`).

**IDS VM (192.168.56.1 – the lab gateway, decision D1):**
```bash
sudo nmcli connection add type ethernet ifname enp0s8 con-name netwatch-lab \
     ipv4.method manual ipv4.addresses 192.168.56.1/24 ipv6.method disabled
sudo nmcli connection up netwatch-lab
```

**Kali (192.168.56.20):**
```bash
sudo nmcli connection add type ethernet ifname eth1 con-name netwatch-lab \
     ipv4.method manual ipv4.addresses 192.168.56.20/24 ipv4.gateway 192.168.56.1 ipv6.method disabled
sudo nmcli connection up netwatch-lab
```

**Victim (192.168.56.30):**
```bash
sudo nmcli connection add type ethernet ifname enp0s8 con-name netwatch-lab \
     ipv4.method manual ipv4.addresses 192.168.56.30/24 ipv4.gateway 192.168.56.1 ipv6.method disabled
sudo nmcli connection up netwatch-lab
```

Check on each VM: `ip -br addr` shows the address on the lab adapter.

**Disconnect the internet (do this before EVERY test session):** VM window → **Devices → Network → Network Adapter 1 → untick "Connect Network Adapter"** (or Settings → Network → Adapter 1 → untick *Cable Connected*). Do it on all three VMs.

## T2.6 – T2.9 Lab verification experiments

Record every result (expected vs actual) in the "Lab verification results" table of [PROGRESS.md](PROGRESS.md) and take a screenshot of each.

| ID | Where | Command(s) | Expected result | What it proves |
|---|---|---|---|---|
| **LV-01** | all 3 VMs | `ip -br link` | three **different** MAC addresses on the lab adapters (all start with `08:00:27`) | no duplicate MACs (they would cause false ARP alerts) |
| **LV-02** | all 3 VMs (NAT disconnected) | `ping -c 3 8.8.8.8` and `ip route` | ping fails (`Network is unreachable`); only `192.168.56.0/24` routes (+ `default via 192.168.56.1` on Kali/Victim) | **the lab is isolated** – repeat before every session |
| **LV-03** | each VM | `ping -c 3` the other two IPs | all replies received | basic connectivity |
| **LV-04** | VirtualBox + IDS + Kali | Power off IDS → Adapter 2 Promiscuous = **Deny** → start. IDS: `sudo tcpdump -i enp0s8 -n -e icmp`. Kali: `ping -c 5 192.168.56.30` | IDS shows **no** Kali↔Victim echo packets | *control test*: the setting matters |
| **LV-05** | same | Power off IDS → Promiscuous = **Allow All** → start, repeat LV-04 | IDS shows echo **request and reply** with both MACs | IDS can see other machines' traffic |
| **LV-06** | IDS + Kali | (Allow All) IDS: `sudo tcpdump -p -i enp0s8 -n -e icmp` (‑p = guest promiscuous **off**) while Kali pings Victim; then in a second terminal during a normal capture: `ip -d link show enp0s8 \| grep -o 'promiscuity [0-9]*'` | with `-p`: no Kali↔Victim packets; normal capture: `promiscuity 1` | both levels needed: VirtualBox *and* Ubuntu promiscuous mode (NetWatch IDS switches Ubuntu's on automatically) |
| **LV-07** | IDS + Kali | IDS: `sudo tcpdump -i enp0s8 -n -e arp`. Kali: `sudo ip neigh flush all; sudo arping -c 3 -I eth1 192.168.56.30` | IDS shows `Reply 192.168.56.30 is-at 08:00:27:…` sent to Kali | unicast ARP replies are visible (ARP detection needs this) |
| **LV-08** | IDS + Kali | IDS: `sudo tcpdump -i enp0s8 -n -w lv08.pcap host 192.168.56.20` (Ctrl+C after the scan). Kali: `sudo nmap -v -n -sS -p 1-1000 192.168.56.30` | Wireshark filter `tcp.flags.syn==1 && tcp.flags.ack==0` count ≈ nmap's *Raw packets sent*; tcpdump prints `0 packets dropped by kernel` | no packet loss at full scan speed (also tests Hyper-V) |
| **LV-09** | IDS + Kali | Capture each attack in Wireshark on `enp0s8`, save as `docs/pcaps/LV-09-<type>.pcapng`: `nmap -sS`, `-sT`, `-sU --top-ports 50`, `-sF`, `-sN`, `-sX` against .30, and `sudo arpspoof -i eth1 -t 192.168.56.30 192.168.56.1` (10 s) | Identify each with display filters: SYN `tcp.flags==0x002`, FIN `tcp.flags==0x001`, NULL `tcp.flags==0x000`, Xmas `tcp.flags==0x029`, UDP `udp`, spoofing `arp.opcode==2` (Wireshark also shows *"duplicate use of 192.168.56.1 detected"*) | methodology step 4 (observation); screenshots for the report |

**If LV-05 fails:** check the internal network name is spelled identically on all VMs; change settings only while the VM is **powered off**; keep the adapter type Intel PRO/1000; make sure you are capturing on the lab adapter (`enp0s8`), not the NAT one.

## T2.10 Copy the project into the IDS VM

The project lives on Windows in `D:\Netwatch IDS`. Easiest way – a VirtualBox shared folder:

1. IDS VM window → **Devices → Insert Guest Additions CD image…**, then in the VM:
   ```bash
   sudo apt install -y build-essential bzip2
   sudo /media/$USER/VBox_GAs_*/VBoxLinuxAdditions.run
   sudo usermod -aG vboxsf $USER      # then restart the VM
   ```
2. Power off → **Settings → Shared Folders → +** → Folder path `D:\Netwatch IDS`, name `netwatch`, tick *Read-only* and *Auto-mount*.
3. In the VM, copy it (without the Windows virtual environment):
   ```bash
   mkdir -p ~/NetWatch_IDS
   rsync -a --exclude venv --exclude study --exclude data --exclude logs /media/sf_netwatch/ ~/NetWatch_IDS/
   cd ~/NetWatch_IDS
   python3 -m venv venv && ./venv/bin/pip install -r requirements.txt   # needs NAT adapter connected
   ./venv/bin/python -m pytest
   ```
4. In `config.py` set `INTERFACE = "enp0s8"` (or whatever `ip -br addr` shows with `192.168.56.1`).
5. Disconnect the NAT adapters again, run LV-02, and start NetWatch IDS: `sudo ./venv/bin/python app.py`.

(Alternative: copy the folder with a USB stick – VirtualBox → Devices → USB.)
