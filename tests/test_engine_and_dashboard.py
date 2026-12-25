"""Detection Engine (integration of modules) and Web Dashboard tests."""
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from alerts import Alert
from conftest import (GATEWAY_IP, GATEWAY_MAC, KALI_IP, KALI_MAC, T0, VICTIM_IP, VICTIM_MAC,
                      arp_reply, make_settings, tcp)
from dashboard import create_app, display_time
from detectors import DetectionEngine


def make_engine(database, alert_manager, **overrides):
    return DetectionEngine(make_settings(**overrides), database, alert_manager)


# -------------------------------------------------------------------- engine
def test_devices_are_learned_from_arp_and_ip(database, alert_manager):
    engine = make_engine(database, alert_manager)
    engine.process(arp_reply(GATEWAY_IP, GATEWAY_MAC))
    engine.process(tcp(80, flags="SA", src=VICTIM_IP, smac=VICTIM_MAC, dst=KALI_IP))
    assert database.load_devices() == {GATEWAY_IP: GATEWAY_MAC, VICTIM_IP: VICTIM_MAC}


def test_devices_are_learned_from_ping_and_ping_never_alerts(database, alert_manager):
    """Real-traffic finding: devices that only ping must still be listed, so the
    first ARP packet ever seen for them is not blindly trusted."""
    from scapy.layers.inet import ICMP
    engine = make_engine(database, alert_manager)
    for i in range(50):
        pkt = Ether(src=VICTIM_MAC, dst=GATEWAY_MAC) / IP(src=VICTIM_IP, dst=GATEWAY_IP) / ICMP()
        pkt.time = T0 + i
        engine.handle_packet(pkt)
    assert database.load_devices() == {VICTIM_IP: VICTIM_MAC}
    assert database.get_stats()["total_alerts"] == 0
    # the learned MAC now protects the victim
    assert engine.process(arp_reply(VICTIM_IP, KALI_MAC, to_ip=GATEWAY_IP, t=T0 + 60)).level == "Medium"


def test_devices_outside_lab_or_broadcast_are_not_recorded(database, alert_manager):
    engine = make_engine(database, alert_manager)
    engine.process(tcp(80, src="8.8.8.8", smac="08:00:27:00:00:99"))
    engine.process(tcp(80, src="192.168.56.255", smac="08:00:27:00:00:98"))
    engine.process(arp_reply("0.0.0.0", KALI_MAC))
    engine.process(tcp(80, src=KALI_IP, smac="ff:ff:ff:ff:ff:ff"))
    assert database.load_devices() == {}


def test_wrong_gateway_mac_is_never_learned(database, alert_manager):
    engine = make_engine(database, alert_manager, GATEWAY_MAC=GATEWAY_MAC)
    engine.process(arp_reply(GATEWAY_IP, KALI_MAC))      # forged, before the real one
    assert GATEWAY_IP not in database.load_devices()
    assert database.get_stats()["arp_spoofing_alerts"] == 1


def test_full_pipeline_port_scan(database, alert_manager, printed):
    engine = make_engine(database, alert_manager)
    for p in range(1, 200):
        engine.process(tcp(p, t=T0 + p * 0.001))
    stats = database.get_stats()
    assert stats["port_scan_alerts"] == 1           # 178 repeats suppressed
    assert alert_manager.suppressed_count == 178
    assert len(printed) == 1
    assert KALI_IP in database.load_devices()


def test_full_pipeline_arp_spoofing(database, alert_manager):
    engine = make_engine(database, alert_manager)
    engine.process(arp_reply(GATEWAY_IP, GATEWAY_MAC))
    engine.process(arp_reply(KALI_IP, KALI_MAC))
    engine.process(arp_reply(GATEWAY_IP, KALI_MAC, t=T0 + 1))
    row = database.get_recent_alerts()[0]
    assert (row["level"], row["attacker_ip"], row["target_ip"]) == ("Critical", KALI_IP, GATEWAY_IP)


def test_baseline_survives_restart(database, alert_manager):
    make_engine(database, alert_manager).process(arp_reply(VICTIM_IP, VICTIM_MAC))
    restarted = make_engine(database, alert_manager)            # new engine, same database
    alert = restarted.process(arp_reply(VICTIM_IP, KALI_MAC, t=T0 + 100))
    assert alert is not None and alert.level == "Medium"


def test_handle_packet_counts_and_never_raises(database, alert_manager):
    engine = make_engine(database, alert_manager)
    pkt = Ether(src=KALI_MAC) / IP(src=KALI_IP, dst=VICTIM_IP) / TCP(dport=22, flags="S")
    pkt.time = T0
    engine.handle_packet(pkt)
    engine.handle_packet(object())                  # broken input must not stop capture
    assert engine.packets_captured == 2
    assert engine.status()["packets_analysed"] == 1


# ----------------------------------------------------------------- dashboard
def _client(database, running=True):
    status = {"running": running, "mode": "Live capture on enp0s8", "packets_captured": 1234,
              "last_packet_time": T0, "started_at": T0, "alerts_suppressed": 7}
    settings = make_settings(TRUSTED_DEVICES=[{"ip": "192.168.56.40"}])
    return create_app(database, lambda: status, settings=settings).test_client()


def test_dashboard_shows_cards_alerts_and_devices(database, alert_manager):
    engine = make_engine(database, alert_manager)
    engine.process(arp_reply(GATEWAY_IP, GATEWAY_MAC))
    engine.process(arp_reply(KALI_IP, KALI_MAC))
    engine.process(arp_reply(GATEWAY_IP, KALI_MAC, t=T0 + 1))
    for p in range(1, 30):
        engine.process(tcp(p, t=T0 + 2))
    html = _client(database).get("/").get_data(as_text=True)
    for text in ["NetWatch IDS", "Monitoring", "Total alerts", "Port scan alerts",
                 "ARP spoofing alerts", "Devices detected", "Recent security alerts",
                 "Network devices", "Critical", "High", "Gateway", KALI_MAC, "1,234"]:
        assert text in html, text
    assert '<meta http-equiv="refresh" content="5">' in html


def test_dashboard_empty_and_stopped(database):
    html = _client(database, running=False).get("/").get_data(as_text=True)
    assert "No alerts yet" in html and "Not capturing" in html


def test_api_stats_matches_database(database, alert_manager):
    alert_manager.handle(Alert(timestamp=T0, alert_type="ARP Spoofing", level="Medium",
                               attacker_ip=None, attacker_mac=KALI_MAC, target_ip=VICTIM_IP,
                               details="x"))
    data = _client(database).get("/api/stats").get_json()
    assert data["stats"] == database.get_stats()
    assert data["status"]["running"] is True


def test_display_time_format():
    assert display_time("2026-11-07 14:32:08") == "07-11-2026 14:32:08"
    assert display_time(None) == "-"
