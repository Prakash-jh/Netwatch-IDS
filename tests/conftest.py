"""
Shared helpers for the unit tests.

The unit tests build packets by hand with Scapy so each rule can be checked
exactly (e.g. "20 ports = no alert, 21 ports = alert"). This is only for
testing the logic. Real traffic is tested separately with recorded captures
(tests/test_real_captures.py) and in the lab.
"""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from alerts import AlertManager  # noqa: E402
from database import Database  # noqa: E402
from packet_reader import parse_packet  # noqa: E402

KALI_IP, KALI_MAC = "192.168.56.20", "08:00:27:3a:9c:11"
VICTIM_IP, VICTIM_MAC = "192.168.56.30", "08:00:27:00:00:30"
GATEWAY_IP, GATEWAY_MAC = "192.168.56.1", "08:00:27:00:00:01"
T0 = 1_800_000_000.0   # a fixed start time for repeatable tests


def make_settings(**overrides):
    values = dict(
        LAB_SUBNET="192.168.56.0/24",
        GATEWAY_IP=GATEWAY_IP,
        GATEWAY_MAC="",
        TRUSTED_DEVICES=[],
        PORT_SCAN_THRESHOLD=20,
        PORT_SCAN_WINDOW_SECONDS=10,
        UDP_SERVICE_PORTS={53, 67, 68, 123, 137, 138, 5353},
        DUPLICATE_SUPPRESSION_SECONDS=60,
        DASHBOARD_REFRESH_SECONDS=5,
        RECENT_ALERTS_LIMIT=50,
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def tcp(dport, flags="S", t=T0, src=KALI_IP, dst=VICTIM_IP, smac=KALI_MAC, sport=40000):
    pkt = Ether(src=smac, dst=VICTIM_MAC) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    pkt.time = t
    return parse_packet(pkt)


def udp(dport, t=T0, src=KALI_IP, dst=VICTIM_IP, smac=KALI_MAC, sport=50000):
    pkt = Ether(src=smac, dst=VICTIM_MAC) / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
    pkt.time = t
    return parse_packet(pkt)


def arp_reply(ip, mac, to_ip=VICTIM_IP, to_mac=VICTIM_MAC, t=T0):
    pkt = Ether(src=mac, dst=to_mac) / ARP(op=2, psrc=ip, hwsrc=mac, pdst=to_ip, hwdst=to_mac)
    pkt.time = t
    return parse_packet(pkt)


def arp_request(ip, mac, asks_for=VICTIM_IP, t=T0):
    pkt = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=ip, hwsrc=mac, pdst=asks_for)
    pkt.time = t
    return parse_packet(pkt)


@pytest.fixture
def database(tmp_path):
    db = Database(tmp_path / "test.db")
    db.init_schema()
    yield db
    db.close()


@pytest.fixture
def printed():
    return []


@pytest.fixture
def alert_manager(database, printed):
    return AlertManager(database, suppression_seconds=60, printer=printed.append)
