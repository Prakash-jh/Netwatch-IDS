"""
Trusted devices list (synopsis section 9.3).

Holds the IP and MAC addresses from config.TRUSTED_DEVICES so both detectors
can quickly ask: "is this packet from a trusted device?"
"""
from typing import Iterable, Optional


class TrustedDevices:
    def __init__(self, entries: Iterable[dict] = ()):
        self.ips = set()
        self.macs = set()
        for entry in entries:
            if entry.get("ip"):
                self.ips.add(str(entry["ip"]).strip())
            if entry.get("mac"):
                self.macs.add(str(entry["mac"]).strip().lower())

    def contains(self, ip: Optional[str] = None, mac: Optional[str] = None) -> bool:
        """True if the IP or the MAC belongs to a trusted device."""
        return (ip is not None and ip in self.ips) or (
            mac is not None and mac.lower() in self.macs)

    def __len__(self) -> int:
        return len(self.ips | self.macs)
