"""
Packet Reader Module (synopsis section 8.2, Table 9.1).

Takes one captured Scapy packet and pulls out ONLY the header details the
detectors need. The payload (message contents) is never copied, so it can
never be stored (Privacy requirement, Table 12.2).
"""
from dataclasses import dataclass
from typing import Optional

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether


@dataclass(frozen=True)
class PacketInfo:
    """The useful details of one packet. No payload field exists on purpose."""

    timestamp: float               # capture time (seconds since 1970)
    protocol: str                  # "TCP", "UDP", "ARP" or "IP" (other IPv4, e.g. ping)
    src_mac: Optional[str] = None  # Ethernet header
    dst_mac: Optional[str] = None
    src_ip: Optional[str] = None   # IP header
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None  # TCP / UDP header
    dst_port: Optional[int] = None
    tcp_flags: Optional[str] = None  # e.g. "S", "SA", "FPU", "" (no flags)
    arp_op: Optional[int] = None         # 1 = request ("who has?"), 2 = reply ("is at")
    arp_sender_ip: Optional[str] = None  # ARP packet: "this IP ...
    arp_sender_mac: Optional[str] = None  # ... is at this MAC"
    arp_target_ip: Optional[str] = None
    arp_target_mac: Optional[str] = None


def _mac(value) -> Optional[str]:
    """Return a MAC address in one standard form (lower case), or None."""
    return str(value).lower() if value else None


def parse_packet(packet) -> Optional[PacketInfo]:
    """
    Read one Scapy packet.

    Returns a PacketInfo for ARP packets and IPv4 packets. TCP and UDP packets
    also get their ports and flags (port scan detector); other IPv4 packets
    such as ping (ICMP) get protocol "IP" and are only used to list devices.
    Returns None for every other kind of packet (e.g. IPv6).
    """
    try:
        timestamp = float(packet.time)
    except (AttributeError, TypeError, ValueError):
        return None

    src_mac = dst_mac = None
    if packet.haslayer(Ether):
        src_mac = _mac(packet[Ether].src)
        dst_mac = _mac(packet[Ether].dst)

    # ---- ARP packet -------------------------------------------------------
    if packet.haslayer(ARP):
        arp = packet[ARP]
        return PacketInfo(
            timestamp=timestamp,
            protocol="ARP",
            src_mac=src_mac,
            dst_mac=dst_mac,
            arp_op=int(arp.op),
            arp_sender_ip=arp.psrc,
            arp_sender_mac=_mac(arp.hwsrc),
            arp_target_ip=arp.pdst,
            arp_target_mac=_mac(arp.hwdst),
        )

    # ---- IPv4 packet carrying TCP or UDP ----------------------------------
    if not packet.haslayer(IP):
        return None
    ip = packet[IP]

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        return PacketInfo(
            timestamp=timestamp,
            protocol="TCP",
            src_mac=src_mac,
            dst_mac=dst_mac,
            src_ip=ip.src,
            dst_ip=ip.dst,
            src_port=int(tcp.sport),
            dst_port=int(tcp.dport),
            tcp_flags=str(tcp.flags),
        )

    if packet.haslayer(UDP):
        udp = packet[UDP]
        return PacketInfo(
            timestamp=timestamp,
            protocol="UDP",
            src_mac=src_mac,
            dst_mac=dst_mac,
            src_ip=ip.src,
            dst_ip=ip.dst,
            src_port=int(udp.sport),
            dst_port=int(udp.dport),
        )

    # Any other IPv4 packet (ping, etc.): only addresses, used for the device list.
    return PacketInfo(
        timestamp=timestamp,
        protocol="IP",
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=ip.src,
        dst_ip=ip.dst,
    )
