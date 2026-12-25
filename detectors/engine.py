"""
Detection Engine: connects the Packet Reader, the two detectors, the device
list and the Alert Module (synopsis Figure 11.1 / Figure 11.3).

For every captured packet:
    packet -> parse_packet() -> PacketInfo
           -> ARP?      -> ArpSpoofDetector
           -> TCP/UDP?  -> PortScanDetector
           -> remember the device (IP + MAC) if it is new
           -> any alert -> AlertManager (suppress repeats, print, save)
"""
import ipaddress
import logging
import time

from packet_reader import parse_packet

from .arp_spoof import ArpSpoofDetector
from .port_scan import PortScanDetector
from .trusted import TrustedDevices

logger = logging.getLogger("netwatch.engine")


def _is_unicast_mac(mac: str) -> bool:
    if not mac or mac == "00:00:00:00:00:00":
        return False
    try:
        return int(mac.split(":")[0], 16) & 1 == 0   # lowest bit of first byte = group address
    except ValueError:
        return False


class DetectionEngine:
    def __init__(self, settings, database, alert_manager):
        self.database = database
        self.alert_manager = alert_manager
        self.lab_network = ipaddress.ip_network(settings.LAB_SUBNET, strict=False)
        self.gateway_ip = settings.GATEWAY_IP
        self.gateway_mac = (settings.GATEWAY_MAC or "").lower() or None
        self.trusted = TrustedDevices(settings.TRUSTED_DEVICES)

        # IP -> first MAC seen. Loaded from the 'devices' table so the baseline
        # survives a restart of the IDS. Shared with the ARP detector.
        self.known_devices = database.load_devices()

        self.port_scan = PortScanDetector(
            threshold=settings.PORT_SCAN_THRESHOLD,
            window_seconds=settings.PORT_SCAN_WINDOW_SECONDS,
            trusted=self.trusted,
            udp_service_ports=settings.UDP_SERVICE_PORTS,
            lab_subnet=settings.LAB_SUBNET,
        )
        self.arp_spoof = ArpSpoofDetector(
            known_devices=self.known_devices,
            gateway_ip=settings.GATEWAY_IP,
            gateway_mac=settings.GATEWAY_MAC,
            trusted=self.trusted,
        )

        # Numbers shown as "system status" on the dashboard.
        self.started_at = time.time()
        self.packets_captured = 0
        self.packets_analysed = 0
        self.last_packet_time = None
        self.errors = 0

    # ------------------------------------------------------------ device list
    def _learn_device(self, ip: str, mac: str, timestamp: float) -> None:
        if not ip or not _is_unicast_mac(mac) or ip in self.known_devices:
            return
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return
        if (address not in self.lab_network
                or address in (self.lab_network.network_address, self.lab_network.broadcast_address)):
            return
        # Never learn a wrong MAC for the gateway when its real MAC is configured.
        if ip == self.gateway_ip and self.gateway_mac and mac != self.gateway_mac:
            return
        self.known_devices[ip] = mac
        self.database.add_device(ip, mac, timestamp)
        logger.info("New device: %s (%s)", ip, mac)

    # ------------------------------------------------------------- main steps
    def process(self, info):
        """Run the detectors on one PacketInfo. Returns the alert or None."""
        self.packets_analysed += 1
        alert = None
        if info.protocol == "ARP":
            alert = self.arp_spoof.process(info)
            self._learn_device(info.arp_sender_ip, info.arp_sender_mac, info.timestamp)
        else:
            if info.protocol in ("TCP", "UDP"):
                alert = self.port_scan.process(info)
            self._learn_device(info.src_ip, info.src_mac, info.timestamp)

        if alert is not None:
            self.alert_manager.handle(alert)
        return alert

    def handle_packet(self, packet) -> None:
        """Called by the Packet Capture Module for every captured packet.

        Must never raise: an error here would stop packet capture.
        """
        self.packets_captured += 1
        self.last_packet_time = time.time()
        try:
            info = parse_packet(packet)
            if info is not None:
                self.process(info)
        except Exception:  # keep capturing even if one packet causes a problem
            self.errors += 1
            logger.exception("Error while analysing a packet")

    def status(self) -> dict:
        return {
            "packets_captured": self.packets_captured,
            "packets_analysed": self.packets_analysed,
            "last_packet_time": self.last_packet_time,
            "started_at": self.started_at,
            "errors": self.errors,
            "trusted_devices": len(self.trusted),
            "ignored_trusted_packets": self.port_scan.ignored_trusted + self.arp_spoof.ignored_trusted,
            "alerts_recorded": self.alert_manager.recorded_count,
            "alerts_suppressed": self.alert_manager.suppressed_count,
        }
