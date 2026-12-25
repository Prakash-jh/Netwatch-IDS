"""ARP Spoofing Detection Module tests (synopsis 8.4, Table 10.2, FR-04)."""
from conftest import GATEWAY_IP, GATEWAY_MAC, KALI_IP, KALI_MAC, VICTIM_IP, VICTIM_MAC, arp_reply, arp_request
from detectors import ArpSpoofDetector, TrustedDevices


def detector(known=None, gateway_mac="", trusted=()):
    known = dict(known or {})
    return ArpSpoofDetector(known, GATEWAY_IP, gateway_mac, TrustedDevices(trusted)), known


BASELINE = {GATEWAY_IP: GATEWAY_MAC, VICTIM_IP: VICTIM_MAC, KALI_IP: KALI_MAC}


def test_new_device_is_not_an_alert():
    det, _ = detector()
    assert det.process(arp_reply(VICTIM_IP, VICTIM_MAC)) is None


def test_same_mac_again_is_not_an_alert():
    det, _ = detector(BASELINE)
    assert det.process(arp_reply(VICTIM_IP, VICTIM_MAC)) is None


def test_gateway_spoofing_is_critical_tc04():
    det, _ = detector(BASELINE)
    alert = det.process(arp_reply(GATEWAY_IP, KALI_MAC, to_ip=VICTIM_IP))
    assert alert.alert_type == "ARP Spoofing"
    assert alert.level == "Critical"
    assert alert.target_ip == GATEWAY_IP
    assert alert.attacker_mac == KALI_MAC
    assert alert.attacker_ip == KALI_IP      # found from the MAC
    assert "(gateway)" in alert.details and VICTIM_IP in alert.details


def test_other_device_spoofing_is_medium_tc05():
    det, _ = detector(BASELINE)
    alert = det.process(arp_reply(VICTIM_IP, KALI_MAC, to_ip=GATEWAY_IP))
    assert alert.level == "Medium"
    assert alert.target_ip == VICTIM_IP


def test_unknown_attacker_ip():
    det, _ = detector({VICTIM_IP: VICTIM_MAC})
    alert = det.process(arp_reply(VICTIM_IP, "08:00:27:99:99:99"))
    assert alert.attacker_ip == "Unknown"


def test_configured_gateway_mac_detects_without_learning():
    """Gateway spoofing is caught even if the IDS never saw the real gateway."""
    det, _ = detector({}, gateway_mac=GATEWAY_MAC)
    alert = det.process(arp_reply(GATEWAY_IP, KALI_MAC))
    assert alert is not None and alert.level == "Critical"


def test_configured_gateway_mac_overrides_wrong_learned_mac():
    det, _ = detector({GATEWAY_IP: KALI_MAC}, gateway_mac=GATEWAY_MAC)
    assert det.process(arp_reply(GATEWAY_IP, GATEWAY_MAC)) is None
    assert det.process(arp_reply(GATEWAY_IP, KALI_MAC)).level == "Critical"


def test_arp_requests_are_not_checked():
    det, _ = detector(BASELINE)
    assert det.process(arp_request(GATEWAY_IP, KALI_MAC)) is None


def test_trusted_device_is_ignored():
    det, _ = detector(BASELINE, trusted=[{"mac": KALI_MAC}])
    assert det.process(arp_reply(VICTIM_IP, KALI_MAC)) is None
    assert det.ignored_trusted == 1


def test_trusted_device_pretending_to_be_gateway_still_critical_d3():
    det, _ = detector(BASELINE, trusted=[{"ip": KALI_IP, "mac": KALI_MAC}])
    alert = det.process(arp_reply(GATEWAY_IP, KALI_MAC))
    assert alert is not None and alert.level == "Critical"


def test_saved_mac_is_not_overwritten():
    det, known = detector(BASELINE)
    det.process(arp_reply(GATEWAY_IP, KALI_MAC))
    assert known[GATEWAY_IP] == GATEWAY_MAC
    assert det.process(arp_reply(GATEWAY_IP, KALI_MAC)) is not None   # still detected


def test_probe_with_zero_ip_ignored():
    det, _ = detector(BASELINE)
    assert det.process(arp_reply("0.0.0.0", KALI_MAC)) is None
