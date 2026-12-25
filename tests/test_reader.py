"""Packet Reader Module tests (synopsis 8.2, Table 9.1)."""
from dataclasses import fields

from scapy.layers.inet import ICMP, IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from conftest import KALI_IP, KALI_MAC, T0, VICTIM_IP, VICTIM_MAC, arp_reply, tcp, udp
from packet_reader import PacketInfo, parse_packet


def test_tcp_packet_details():
    info = tcp(80, flags="S")
    assert info.protocol == "TCP"
    assert (info.src_ip, info.dst_ip) == (KALI_IP, VICTIM_IP)
    assert (info.src_mac, info.dst_mac) == (KALI_MAC, VICTIM_MAC)
    assert (info.src_port, info.dst_port) == (40000, 80)
    assert info.tcp_flags == "S"
    assert info.timestamp == T0


def test_tcp_flag_strings_for_scan_types():
    assert tcp(1, flags="F").tcp_flags == "F"
    assert tcp(1, flags="").tcp_flags == ""          # NULL scan
    assert tcp(1, flags="FPU").tcp_flags == "FPU"    # Xmas scan
    assert tcp(1, flags="SA").tcp_flags == "SA"


def test_udp_packet_details():
    info = udp(53)
    assert info.protocol == "UDP"
    assert info.dst_port == 53 and info.src_port == 50000
    assert info.tcp_flags is None


def test_arp_reply_details():
    info = arp_reply("192.168.56.1", KALI_MAC)
    assert info.protocol == "ARP"
    assert info.arp_op == 2
    assert info.arp_sender_ip == "192.168.56.1"
    assert info.arp_sender_mac == KALI_MAC
    assert info.arp_target_ip == VICTIM_IP


def test_mac_addresses_are_lower_case():
    pkt = Ether(src="08:00:27:AA:BB:CC", dst=VICTIM_MAC) / IP(src=KALI_IP, dst=VICTIM_IP) / TCP()
    pkt.time = T0
    assert parse_packet(pkt).src_mac == "08:00:27:aa:bb:cc"


def test_ping_gives_addresses_only():
    """Other IPv4 packets (ping) are read only for the device list."""
    icmp = Ether(src=KALI_MAC, dst=VICTIM_MAC) / IP(src=KALI_IP, dst=VICTIM_IP) / ICMP()
    icmp.time = T0
    info = parse_packet(icmp)
    assert info.protocol == "IP"
    assert (info.src_ip, info.src_mac) == (KALI_IP, KALI_MAC)
    assert info.dst_port is None and info.tcp_flags is None


def test_non_ipv4_packets_are_ignored():
    ipv6 = Ether() / IPv6() / TCP()
    plain = Ether(type=0x88CC) / Raw(b"\x00" * 20)      # e.g. LLDP
    for pkt in (ipv6, plain):
        pkt.time = T0
        assert parse_packet(pkt) is None


def test_payload_is_never_kept():
    """Privacy requirement (Table 12.2): no field can hold message contents."""
    pkt = Ether() / IP(src=KALI_IP, dst=VICTIM_IP) / TCP(dport=80) / Raw(b"password=secret")
    pkt.time = T0
    info = parse_packet(pkt)
    assert "secret" not in repr(info)
    names = {f.name for f in fields(PacketInfo)}
    assert not names & {"payload", "load", "data", "raw"}
