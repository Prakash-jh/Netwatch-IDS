"""
Packet Capture Module (synopsis section 8.1).

Uses Scapy to capture packets from the selected network adapter continuously
in the background (a separate thread), and hands every packet to a callback
(the Detection Engine).

Packets are NOT kept in memory (store=False) and are never written to disk.

It can also read a saved capture file (.pcap, e.g. saved by Wireshark or
tcpdump in the lab). This is used for testing with recorded real traffic.
"""
import logging
import socket
import sys

from scapy.config import conf
from scapy.interfaces import get_if_list
from scapy.sendrecv import AsyncSniffer, sniff

logger = logging.getLogger("netwatch.capture")

# Size of the operating system's waiting area for captured packets. Nmap sends
# about 1000 probes in a fraction of a second; with the default (~200 KB) most
# of that burst was lost before Python could read it (sandbox test ST-06).
# 16 MB holds several thousand packets. Setting it needs administrator rights,
# which packet capture needs anyway.
CAPTURE_BUFFER_BYTES = 16 * 1024 * 1024
SO_RCVBUFFORCE = getattr(socket, "SO_RCVBUFFORCE", 33)   # Linux: may exceed the normal limit


class CaptureError(Exception):
    """Raised when packet capture cannot start. The message explains why."""


def own_mac_if_gateway(interface: str, gateway_ip: str):
    """If THIS machine has `gateway_ip` on `interface`, return that adapter's MAC.

    In our lab the IDS VM is the gateway, so its real MAC is known for certain
    and never has to be learned from (possibly forged) network packets.
    Returns None otherwise.
    """
    try:
        from scapy.arch import get_if_addr, get_if_hwaddr
        if get_if_addr(interface) == gateway_ip:
            return get_if_hwaddr(interface).lower()
    except Exception:  # noqa: BLE001 - unknown interface etc.: simply not detected
        pass
    return None


class PacketCapture:
    def __init__(self, interface: str, bpf_filter: str, on_packet):
        self.interface = interface
        self.bpf_filter = bpf_filter or None
        self.on_packet = on_packet
        self._sniffer = None
        self._socket = None
        self.buffer_bytes = None   # receive buffer actually granted by the OS

    # ----------------------------------------------------------------- checks
    def check_interface(self) -> None:
        available = get_if_list()
        if self.interface not in available:
            raise CaptureError(
                f"Network interface '{self.interface}' was not found.\n"
                f"Available interfaces: {', '.join(available)}\n"
                "Find the lab adapter with:  ip -br addr   (the one with 192.168.56.x)\n"
                "then set INTERFACE in config.py or use --interface NAME."
            )

    def _usable_filter(self):
        """Check the capture filter; if it cannot be compiled, capture everything.

        On Linux, Scapy uses the 'tcpdump' program to compile filters. If it is
        missing the IDS still works (the Packet Reader ignores other packets),
        it only does a little more work.
        """
        if not self.bpf_filter:
            return None
        try:
            from scapy.arch.common import compile_filter
            compile_filter(self.bpf_filter, iface=self.interface)
            return self.bpf_filter
        except Exception as exc:  # noqa: BLE001 - any failure means "no filter"
            logger.warning("Capture filter '%s' could not be used (%s). "
                           "Capturing all packets instead. Install tcpdump to fix: "
                           "sudo apt install tcpdump", self.bpf_filter, exc)
            return None

    # ---------------------------------------------------------- live capture
    def start(self) -> None:
        """Start capturing in a background thread."""
        if sys.platform.startswith("win") and not conf.use_pcap:
            raise CaptureError(
                "Live capture on Windows needs Npcap, which is not installed. "
                "NetWatch IDS is designed to run on the Ubuntu IDS VM (synopsis Table 10.1).")
        self.check_interface()
        bpf = self._usable_filter()
        try:
            # promisc=True: also receive packets addressed to other computers
            self._socket = conf.L2listen(iface=self.interface, filter=bpf, promisc=True)
        except PermissionError as exc:
            raise CaptureError(
                "Permission denied while opening the network adapter. "
                "Packet capture needs administrator rights: run with sudo, e.g.\n"
                "  sudo ./venv/bin/python app.py") from exc
        self._enlarge_buffer()
        self._sniffer = AsyncSniffer(
            opened_socket=self._socket,
            prn=self.on_packet,
            store=False,      # do not keep packets in memory
        )
        self._sniffer.start()
        logger.info("Capturing on interface %s (filter: %s, buffer: %s KB)", self.interface,
                    bpf or "none", self.buffer_bytes // 1024 if self.buffer_bytes else "default")

    def _enlarge_buffer(self) -> None:
        raw = getattr(self._socket, "ins", None)     # the underlying operating-system socket
        if raw is None:
            return
        for option in (SO_RCVBUFFORCE, socket.SO_RCVBUF):
            try:
                raw.setsockopt(socket.SOL_SOCKET, option, CAPTURE_BUFFER_BYTES)
                break
            except OSError:
                continue
        try:
            self.buffer_bytes = raw.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        except OSError:
            self.buffer_bytes = None

    @property
    def is_running(self) -> bool:
        return bool(self._sniffer is not None and self._sniffer.running
                    and self._sniffer.thread is not None and self._sniffer.thread.is_alive())

    def stop(self) -> None:
        if self._sniffer is not None and self._sniffer.running:
            try:
                self._sniffer.stop()
            except Exception:  # noqa: BLE001 - stopping must not crash shutdown
                logger.exception("Error while stopping capture")
        if self._socket is not None:
            try:
                self._socket.close()
            except Exception:  # noqa: BLE001
                pass
        logger.info("Capture stopped")

    # ------------------------------------------------------- offline (pcap)
    @staticmethod
    def read_pcap(path: str, on_packet) -> None:
        """Feed every packet of a saved capture file to `on_packet`."""
        sniff(offline=str(path), prn=on_packet, store=False)
