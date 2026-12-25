"""Port Scan Detection Module tests (synopsis 8.3, 9.2, Table 9.3, FR-03)."""
import pytest

from conftest import KALI_IP, KALI_MAC, T0, VICTIM_IP, tcp, udp
from detectors import PortScanDetector, TrustedDevices, classify_tcp_probe


def detector(trusted=()):
    return PortScanDetector(threshold=20, window_seconds=10, trusted=TrustedDevices(trusted),
                            udp_service_ports={53, 67, 68, 123, 137, 138, 5353},
                            lab_subnet="192.168.56.0/24")


def feed(det, infos):
    return [a for a in (det.process(i) for i in infos) if a is not None]


def test_20_ports_is_not_a_scan():
    det = detector()
    assert feed(det, [tcp(p, t=T0 + p * 0.01) for p in range(1, 21)]) == []


def test_21_ports_is_a_scan():
    det = detector()
    alerts = feed(det, [tcp(p, t=T0 + p * 0.01) for p in range(1, 22)])
    assert len(alerts) == 1
    a = alerts[0]
    assert a.alert_type == "Port Scan" and a.level == "High"
    assert a.attacker_ip == KALI_IP and a.attacker_mac == KALI_MAC
    assert a.target_ip == VICTIM_IP
    assert a.details.startswith("21 different ports contacted in 10 seconds (SYN probes)")


def test_same_port_many_times_counts_once():
    det = detector()
    assert feed(det, [tcp(80, t=T0 + i) for i in range(5)] * 10) == []


def test_old_ports_leave_the_10_second_window():
    det = detector()
    # 15 ports now, 15 different ports 11 seconds later -> never more than 15 in a window
    first = [tcp(p, t=T0) for p in range(1, 16)]
    later = [tcp(p, t=T0 + 11) for p in range(100, 115)]
    assert feed(det, first + later) == []


def test_ports_within_10_seconds_add_up():
    det = detector()
    first = [tcp(p, t=T0) for p in range(1, 16)]
    later = [tcp(p, t=T0 + 9) for p in range(100, 106)]
    assert len(feed(det, first + later)) >= 1


@pytest.mark.parametrize("flags,probe", [("S", "SYN"), ("F", "FIN"), ("", "NULL"), ("FPU", "Xmas")])
def test_every_scan_type_of_table_9_2_is_detected(flags, probe):
    det = detector()
    alerts = feed(det, [tcp(p, flags=flags) for p in range(1, 22)])
    assert len(alerts) == 1
    assert f"({probe} probes)" in alerts[0].details


def test_udp_scan_is_detected():
    det = detector()
    alerts = feed(det, [udp(p) for p in range(1000, 1021)])
    assert len(alerts) == 1 and "(UDP probes)" in alerts[0].details


@pytest.mark.parametrize("flags", ["SA", "A", "PA", "FA", "RA", "R"])
def test_replies_and_normal_traffic_are_not_counted(flags):
    """SYN-ACK, ACK, data, FIN-ACK, RST-ACK and RST are replies, not probes."""
    det = detector()
    assert feed(det, [tcp(p, flags=flags) for p in range(1, 200)]) == []


def test_classify_tcp_probe():
    assert classify_tcp_probe("S") == "SYN"
    assert classify_tcp_probe("SA") is None
    assert classify_tcp_probe("FPU") == "Xmas"
    assert classify_tcp_probe("") == "NULL"


def test_web_server_replying_to_many_clients_is_not_a_scan():
    det = detector()
    # server .30 port 80 -> client ephemeral ports, all with ACK
    replies = [tcp(40000 + i, flags="SA", src=VICTIM_IP, dst=KALI_IP, sport=80) for i in range(100)]
    assert feed(det, replies) == []


def test_udp_replies_from_service_ports_are_ignored():
    det = detector()
    dns_replies = [udp(40000 + i, sport=53) for i in range(100)]
    assert feed(det, dns_replies) == []


def test_broadcast_and_multicast_are_ignored():
    det = detector()
    bcast = [udp(p, dst="192.168.56.255") for p in range(1, 50)]
    mcast = [udp(p, dst="224.0.0.251") for p in range(1, 50)]
    assert feed(det, bcast + mcast) == []


def test_trusted_device_is_ignored_tc07():
    det = detector(trusted=[{"ip": KALI_IP}])
    assert feed(det, [tcp(p) for p in range(1, 200)]) == []
    assert det.ignored_trusted == 199
    det_mac = detector(trusted=[{"mac": KALI_MAC.upper()}])
    assert feed(det_mac, [tcp(p) for p in range(1, 200)]) == []


def test_target_is_the_most_probed_host_and_other_hosts_are_mentioned():
    det = detector()
    infos = [tcp(p, dst="192.168.56.40") for p in range(100, 105)]   # 5 ports
    infos += [tcp(p, dst=VICTIM_IP) for p in range(1, 18)]           # 17 other ports
    alerts = feed(det, infos)
    assert alerts and alerts[0].target_ip == VICTIM_IP
    assert alerts[0].details.startswith("21 different ports")
    # The alert fires on the 21st different port: 5 on .40 + 16 on the victim.
    assert "16 ports on target 192.168.56.30; 1 other host(s) also probed" in alerts[0].details


def test_same_port_on_two_hosts_counts_once():
    """Table 9.3 counts DIFFERENT ports per source IP: port 22 on two hosts = 1 port."""
    det = detector()
    infos = [tcp(p, dst="192.168.56.40") for p in range(1, 15)]
    infos += [tcp(p, dst=VICTIM_IP) for p in range(1, 15)]
    assert feed(det, infos) == []


def test_sources_are_tracked_separately():
    det = detector()
    a = [tcp(p, src="192.168.56.21") for p in range(1, 15)]
    b = [tcp(p, src="192.168.56.22") for p in range(15, 30)]
    assert feed(det, a + b) == []


def test_evidence_start_records_first_probe_time():
    det = detector()
    alerts = feed(det, [tcp(p, t=T0 + p * 0.1) for p in range(1, 22)])
    assert alerts[0].evidence_start == pytest.approx(T0 + 0.1)
    assert alerts[0].timestamp - alerts[0].evidence_start == pytest.approx(2.0)


def test_idle_sources_are_forgotten():
    det = detector()
    feed(det, [tcp(p, t=T0) for p in range(1, 5)])
    feed(det, [tcp(1, src="192.168.56.99", t=T0 + 30)])
    assert det.tracked_sources == 1
