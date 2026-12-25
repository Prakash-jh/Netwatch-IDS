"""
Regression tests with REAL recorded traffic.

The files in tests/captures/ were recorded with tcpdump (headers only, no
message contents) while the real tools ran: nmap (SYN, connect, FIN, NULL,
Xmas, UDP scans) and arpspoof. They were recorded in the sandbox lab
(dev_tools/sandbox_lab), NOT yet in the VirtualBox lab. Replace or add files
recorded in the VirtualBox lab during Phase 5 testing (see docs/TEST_CASES.md).

Each capture is fed packet by packet through the real Detection Engine and the
alerts are compared with the expected result of the test case.
"""
from pathlib import Path

import pytest
from scapy.utils import PcapReader

from alerts import AlertManager
from conftest import make_settings
from detectors import DetectionEngine

CAPTURES = Path(__file__).resolve().parent / "captures"
KALI_IP, KALI_MAC = "192.168.56.20", "08:00:27:3a:9c:11"
VICTIM_IP, GATEWAY_IP = "192.168.56.30", "192.168.56.1"
TRUSTED_KALI = [{"ip": KALI_IP, "mac": KALI_MAC}]

# file -> (settings overrides, expected alerts as (type, level, attacker_mac, target_ip))
EXPECTED = {
    "TC-01.pcap": ({}, []),
    "TC-02.pcap": ({}, [("Port Scan", "High", KALI_MAC, VICTIM_IP)]),
    "TC-02A.pcap": ({}, [("Port Scan", "High", KALI_MAC, VICTIM_IP)]),
    "TC-02B.pcap": ({}, [("Port Scan", "High", KALI_MAC, VICTIM_IP)]),
    "TC-02C.pcap": ({}, [("Port Scan", "High", KALI_MAC, VICTIM_IP)]),
    "TC-02D.pcap": ({}, [("Port Scan", "High", KALI_MAC, VICTIM_IP)]),
    "TC-04.pcap": ({}, [("ARP Spoofing", "Critical", KALI_MAC, GATEWAY_IP)]),
    "TC-05.pcap": ({}, [("ARP Spoofing", "Medium", KALI_MAC, VICTIM_IP)]),
    "TC-03.pcap": ({}, [("Port Scan", "High", KALI_MAC, VICTIM_IP)]),
    "TC-07.pcap": ({"TRUSTED_DEVICES": TRUSTED_KALI}, []),
    "TC-07B.pcap": ({"TRUSTED_DEVICES": TRUSTED_KALI}, [("ARP Spoofing", "Critical", KALI_MAC, GATEWAY_IP)]),
    # one session: SYN scan, then gateway spoofing, then victim spoofing
    "TC-08.pcap": ({}, [("Port Scan", "High", KALI_MAC, VICTIM_IP),
                        ("ARP Spoofing", "Critical", KALI_MAC, GATEWAY_IP),
                        ("ARP Spoofing", "Medium", KALI_MAC, VICTIM_IP)]),
    # 150 s of continuous gateway spoofing -> once per minute = 3 alerts
    "ST-02.pcap": ({}, [("ARP Spoofing", "Critical", KALI_MAC, GATEWAY_IP)] * 3),
}


def replay(path, database, **overrides):
    printed = []
    manager = AlertManager(database, suppression_seconds=60, printer=printed.append)
    engine = DetectionEngine(make_settings(**overrides), database, manager)
    with PcapReader(str(path)) as reader:
        for packet in reader:
            engine.handle_packet(packet)
    return engine, database.get_recent_alerts(1000)[::-1]


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_real_capture(name, database):
    path = CAPTURES / name
    if not path.exists():
        pytest.skip(f"{name} not recorded yet")
    overrides, expected = EXPECTED[name]
    engine, alerts = replay(path, database, **overrides)
    got = [(a["alert_type"], a["level"], a["attacker_mac"], a["target_ip"]) for a in alerts]
    assert got == expected
    assert engine.errors == 0
    # attacker IP: the scanner's source IP, or for ARP spoofing found from Kali's MAC
    assert all(a["attacker_ip"] == KALI_IP for a in alerts)


@pytest.mark.parametrize("name,probe", [("TC-02.pcap", "SYN"), ("TC-02A.pcap", "SYN"),
                                        ("TC-02B.pcap", "FIN"), ("TC-02C.pcap", "NULL"),
                                        ("TC-02D.pcap", "Xmas"), ("TC-03.pcap", "UDP")])
def test_probe_types_are_named(name, probe, database):
    """The alert details name the probe type of each Table 9.2 scan."""
    path = CAPTURES / name
    if not path.exists():
        pytest.skip(f"{name} not recorded yet")
    _, alerts = replay(path, database)
    assert f"({probe} probes)" in alerts[0]["details"]


def test_once_per_minute_in_real_capture(database):
    """ST-02: the three alerts are at least 60 s apart."""
    path = CAPTURES / "ST-02.pcap"
    if not path.exists():
        pytest.skip("ST-02.pcap not recorded yet")
    _, alerts = replay(path, database)
    from datetime import datetime
    times = [datetime.strptime(a["alert_time"], "%Y-%m-%d %H:%M:%S") for a in alerts]
    assert all((b - a).total_seconds() >= 59 for a, b in zip(times, times[1:]))
