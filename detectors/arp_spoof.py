"""
ARP Spoofing Detection Module (synopsis sections 8.4, 9.3, Table 10.2).

How it works:
  * `known_devices` is the table of IP -> first MAC address seen. It is the
    same data as the 'devices' database table (shared with the engine).
  * Every ARP REPLY says "IP x is at MAC y". If x is already known with a
    DIFFERENT MAC, somebody is pretending to be x -> "ARP Spoofing" alert.
  * If x is the gateway (router) -> level Critical, otherwise Medium.
  * Trusted devices are ignored, EXCEPT gateway impersonation, which is always
    reported (approved decision D3).
  * The saved MAC is never overwritten, so a spoofing attack that continues
    keeps being detected (the Alert Module limits it to one alert a minute).
"""
from typing import Optional

from alerts import ARP_SPOOFING, LEVEL_CRITICAL, LEVEL_MEDIUM, Alert

ARP_REPLY = 2


class ArpSpoofDetector:
    def __init__(self, known_devices: dict, gateway_ip: str, gateway_mac: str, trusted):
        self.known_devices = known_devices
        self.gateway_ip = gateway_ip
        self.gateway_mac = (gateway_mac or "").lower() or None
        self.trusted = trusted
        self.ignored_trusted = 0

    def expected_mac(self, ip: str) -> Optional[str]:
        """The MAC this IP should have: configured gateway MAC, else first seen."""
        if ip == self.gateway_ip and self.gateway_mac:
            return self.gateway_mac
        return self.known_devices.get(ip)

    def _find_ip_of_mac(self, mac: str, exclude_ip: str) -> str:
        """Which IP normally uses this MAC? That is the attacker's real IP."""
        for ip, known_mac in self.known_devices.items():
            if known_mac == mac and ip != exclude_ip:
                return ip
        return "Unknown"

    def process(self, info) -> Optional[Alert]:
        """Check one ARP packet. Returns an Alert or None."""
        if info.protocol != "ARP" or info.arp_op != ARP_REPLY:
            return None
        ip, mac = info.arp_sender_ip, info.arp_sender_mac
        if not ip or not mac or ip == "0.0.0.0":
            return None

        expected = self.expected_mac(ip)
        if expected is None or expected == mac:
            return None          # new device (saved by the engine) or no change

        is_gateway = ip == self.gateway_ip
        if not is_gateway and self.trusted.contains(ip=ip, mac=mac):
            self.ignored_trusted += 1
            return None

        level = LEVEL_CRITICAL if is_gateway else LEVEL_MEDIUM
        who = f"{ip} (gateway)" if is_gateway else ip
        details = (f"MAC address of {who} changed from {expected} to {mac}; "
                   f"forged ARP reply sent to {info.arp_target_ip}")
        return Alert(
            timestamp=info.timestamp,
            alert_type=ARP_SPOOFING,
            level=level,
            attacker_ip=self._find_ip_of_mac(mac, exclude_ip=ip),
            attacker_mac=mac,
            target_ip=ip,
            details=details,
            evidence_start=info.timestamp,
        )
