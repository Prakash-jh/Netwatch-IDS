"""
NetWatch IDS - settings file (synopsis section 9.3 and FR-07).

This is the ONLY file you normally need to edit. Every limit, address and
trusted device used by the detectors comes from here, so values can be
changed during testing without touching the program code.
"""
from pathlib import Path

# Folder that contains this file (the project root). Used to build paths.
BASE_DIR = Path(__file__).resolve().parent

# --------------------------------------------------------------------------
# 1. Packet capture (Module 8.1)
# --------------------------------------------------------------------------
# Network adapter connected to the lab network on the Ubuntu IDS VM.
# Find it with:  ip -br addr   (the one that has 192.168.56.1)
# Typical VirtualBox names: enp0s3 (adapter 1), enp0s8 (adapter 2).
INTERFACE = "enp0s8"

# Capture filter: the operating system passes ONLY these packets to NetWatch
# IDS, so the program keeps up even when the network is busy:
#   * ARP packets                         -> ARP spoofing check, device list
#   * IPv4 packets that are not TCP       -> UDP scan check, device list (ping...)
#   * TCP packets WITHOUT ACK and RST     -> port scan check (SYN, FIN, NULL,
#                                            Xmas probes; first packet of a
#                                            TCP connect scan)
# TCP packets with ACK (web pages, file downloads...) are never used by the
# detectors, so they are dropped before they reach Python.
# (Tested: with "arp or ip" the IDS missed 74% of packets during heavy
# downloads - test ST-05.)
CAPTURE_FILTER = "arp or (ip and not tcp) or (tcp and tcp[tcpflags] & (tcp-ack|tcp-rst) == 0)"

# --------------------------------------------------------------------------
# 2. Lab network
# --------------------------------------------------------------------------
# Devices are only recorded if their IP address is inside this network.
LAB_SUBNET = "192.168.56.0/24"

# The router (gateway) of the lab. In our lab the IDS VM itself is the gateway.
GATEWAY_IP = "192.168.56.1"

# Real MAC address of the gateway's lab adapter (find it with: ip -br link).
# Example: "08:00:27:12:34:56"
# If left empty (""):
#   * if GATEWAY_IP belongs to this IDS machine (our lab design), NetWatch IDS
#     reads the MAC of its own adapter automatically at start-up;
#   * otherwise the first MAC seen for GATEWAY_IP is trusted.
# With a known gateway MAC, gateway spoofing is detected even if the attack
# started before NetWatch IDS was switched on.
GATEWAY_MAC = ""

# --------------------------------------------------------------------------
# 3. Trusted devices (synopsis section 9.3, test case TC-07)
# --------------------------------------------------------------------------
# Trusted devices are ignored by both detectors:
#   * Port scan detector: packets from a trusted IP or MAC are not counted.
#   * ARP spoofing detector: an IP/MAC change involving a trusted IP or MAC
#     does not raise an alert.
# EXCEPTION (approved decision D3): anyone claiming to be the GATEWAY is
# ALWAYS reported as Critical, even if it is a trusted device.
#
# Each entry may contain "ip", "mac" or both, plus an optional "name".
# Example:
# TRUSTED_DEVICES = [
#     {"name": "Admin laptop", "ip": "192.168.56.40", "mac": "08:00:27:aa:bb:cc"},
# ]
TRUSTED_DEVICES = []

# --------------------------------------------------------------------------
# 4. Detection rules (synopsis Table 9.3)
# --------------------------------------------------------------------------
# Port scan: alert when ONE source IP contacts MORE THAN this many different
# destination ports ...
PORT_SCAN_THRESHOLD = 20
# ... within this many seconds (sliding window).
PORT_SCAN_WINDOW_SECONDS = 10

# UDP packets sent FROM these well-known service ports are replies from
# services (DNS, DHCP, NTP, NetBIOS, mDNS), not scan probes, so they are not
# counted. This prevents false alarms from normal network services.
UDP_SERVICE_PORTS = {53, 67, 68, 123, 137, 138, 5353}

# --------------------------------------------------------------------------
# 5. Alerts (Module 8.5)
# --------------------------------------------------------------------------
# The same alert (same type, same attacker, same target) is recorded at most
# once per this many seconds.
DUPLICATE_SUPPRESSION_SECONDS = 60

# --------------------------------------------------------------------------
# 6. Database and log files
# --------------------------------------------------------------------------
DATABASE_PATH = BASE_DIR / "data" / "netwatch.db"
LOG_FILE = BASE_DIR / "logs" / "netwatch.log"

# --------------------------------------------------------------------------
# 7. Web dashboard (Module 8.6)
# --------------------------------------------------------------------------
# 127.0.0.1 = dashboard can only be opened on the IDS machine itself.
DASHBOARD_HOST = "127.0.0.1"
DASHBOARD_PORT = 5000
# Page reloads itself every this many seconds. Speed requirement (Table 12.2):
# detection time + refresh time must be <= 10 s. Measured in the sandbox lab:
# TCP scans 0.15-0.2 s and ARP spoofing 0.03-0.05 s, but an Nmap UDP scan took
# 0.3-7.4 s (Nmap slows down when the victim limits its replies).
# 7.4 s + 2 s = 9.4 s, inside the limit; 5 s would not be.
DASHBOARD_REFRESH_SECONDS = 2
# Number of latest alerts shown in the "Recent Security Alerts" table.
RECENT_ALERTS_LIMIT = 50
