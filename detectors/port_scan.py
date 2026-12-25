"""
Port Scan Detection Module (synopsis sections 8.3, 9.2, 9.3).

Rule (Table 9.3): count the DIFFERENT destination ports contacted by one
source IP in the last 10 seconds. More than 20 -> "Port Scan" alert, level High.

Which packets are counted ("probes"):
  * TCP packets WITHOUT the ACK flag. In a normal TCP conversation every
    packet after the very first SYN carries ACK, so packets without ACK are
    connection attempts or unusual probes. This catches every scan type in
    Table 9.2: SYN (-sS), Connect (-sT, its first packet is a SYN),
    FIN (-sF), NULL (-sN) and Xmas (-sX).
    Replies from a scanned computer (SYN-ACK, RST-ACK) carry ACK, so a busy
    web server answering many clients is never mistaken for a scanner.
    Packets with RST are also skipped: RST means "stop/refused", it is a
    reply, never a probe.
  * UDP packets (UDP scan, -sU), except replies sent from well-known service
    ports such as DNS (config.UDP_SERVICE_PORTS).
  * Packets to broadcast or multicast addresses are skipped (they are not
    aimed at one computer).
  * Packets from trusted devices are skipped (section 9.3).
"""
import ipaddress
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Optional

from alerts import LEVEL_HIGH, PORT_SCAN, Alert


def classify_tcp_probe(flags: str) -> Optional[str]:
    """Return the scan probe type for a TCP flag string, or None if not a probe.

    Scapy writes flags as letters: F=FIN S=SYN R=RST P=PSH A=ACK U=URG.
    """
    if "A" in flags or "R" in flags:
        return None                     # replies / normal conversation traffic
    if "S" in flags:
        return "SYN"                    # SYN scan and TCP connect scan
    if flags == "":
        return "NULL"                   # no flags at all
    if "F" in flags and "P" in flags and "U" in flags:
        return "Xmas"                   # FIN + PSH + URG "lit up like a tree"
    if "F" in flags:
        return "FIN"
    return "Other TCP"                  # e.g. PSH-only or URG-only probes


@dataclass
class _SourceWindow:
    """Everything remembered about ONE source IP for the last 10 seconds."""

    events: deque = field(default_factory=deque)   # (time, dst_ip, dst_port, probe)
    port_counts: Counter = field(default_factory=Counter)     # dst_port -> packets
    dest_ports: dict = field(default_factory=dict)            # dst_ip -> Counter(port)
    probe_counts: Counter = field(default_factory=Counter)    # probe type -> packets
    last_mac: Optional[str] = None

    def add(self, ts, dst_ip, dst_port, probe):
        self.events.append((ts, dst_ip, dst_port, probe))
        self.port_counts[dst_port] += 1
        self.dest_ports.setdefault(dst_ip, Counter())[dst_port] += 1
        self.probe_counts[probe] += 1

    def remove_older_than(self, cutoff):
        """Slide the window: forget events at or before `cutoff`."""
        while self.events and self.events[0][0] <= cutoff:
            _, dst_ip, dst_port, probe = self.events.popleft()
            _decrement(self.port_counts, dst_port)
            _decrement(self.probe_counts, probe)
            ports = self.dest_ports[dst_ip]
            _decrement(ports, dst_port)
            if not ports:
                del self.dest_ports[dst_ip]

    @property
    def distinct_ports(self) -> int:
        return len(self.port_counts)


def _decrement(counter: Counter, key) -> None:
    counter[key] -= 1
    if counter[key] <= 0:
        del counter[key]


class PortScanDetector:
    def __init__(self, threshold: int, window_seconds: float, trusted,
                 udp_service_ports=(), lab_subnet: Optional[str] = None):
        self.threshold = threshold
        self.window = window_seconds
        self.trusted = trusted
        self.udp_service_ports = set(udp_service_ports)
        self._broadcast = None
        if lab_subnet:
            self._broadcast = str(ipaddress.ip_network(lab_subnet, strict=False).broadcast_address)
        self._sources = {}           # src_ip -> _SourceWindow
        self._last_cleanup = None
        self.ignored_trusted = 0     # packets ignored because the sender is trusted

    # ------------------------------------------------------------------ helpers
    def _is_broadcast_or_multicast(self, ip: str) -> bool:
        if ip == "255.255.255.255" or ip == self._broadcast:
            return True
        try:
            return ipaddress.ip_address(ip).is_multicast
        except ValueError:
            return True

    def _probe_type(self, info) -> Optional[str]:
        if info.protocol == "TCP":
            return classify_tcp_probe(info.tcp_flags or "")
        if info.protocol == "UDP":
            if info.src_port in self.udp_service_ports:
                return None
            return "UDP"
        return None

    def _cleanup(self, now: float) -> None:
        """Forget source IPs that have been silent for a whole window."""
        if self._last_cleanup is not None and now - self._last_cleanup < self.window:
            return
        self._last_cleanup = now
        cutoff = now - self.window
        for src in list(self._sources):
            window = self._sources[src]
            window.remove_older_than(cutoff)
            if not window.events:
                del self._sources[src]

    @property
    def tracked_sources(self) -> int:
        return len(self._sources)

    # --------------------------------------------------------------- main step
    def process(self, info) -> Optional[Alert]:
        """Check one TCP/UDP packet. Returns an Alert or None."""
        if info.protocol not in ("TCP", "UDP") or not info.src_ip or info.dst_port is None:
            return None
        probe = self._probe_type(info)
        if probe is None or self._is_broadcast_or_multicast(info.dst_ip):
            return None
        if self.trusted.contains(ip=info.src_ip, mac=info.src_mac):
            self.ignored_trusted += 1
            return None

        now = info.timestamp
        self._cleanup(now)

        window = self._sources.setdefault(info.src_ip, _SourceWindow())
        window.add(now, info.dst_ip, info.dst_port, probe)
        window.remove_older_than(now - self.window)
        if info.src_mac:
            window.last_mac = info.src_mac

        count = window.distinct_ports
        if count <= self.threshold:
            return None

        # Target = the destination that received the most different ports.
        target_ip, target_ports = max(window.dest_ports.items(), key=lambda kv: len(kv[1]))
        other_hosts = len(window.dest_ports) - 1
        probe_names = ", ".join(name for name, _ in window.probe_counts.most_common())
        details = (f"{count} different ports contacted in {self.window:g} seconds "
                   f"({probe_names} probes); {len(target_ports)} ports on target {target_ip}")
        if other_hosts:
            details += f"; {other_hosts} other host(s) also probed"

        return Alert(
            timestamp=now,
            alert_type=PORT_SCAN,
            level=LEVEL_HIGH,
            attacker_ip=info.src_ip,
            attacker_mac=window.last_mac,
            target_ip=target_ip,
            details=details,
            evidence_start=window.events[0][0],
        )
