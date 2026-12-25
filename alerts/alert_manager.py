"""
Alert Module (synopsis section 8.5).

Receives alerts from both detectors and:
  1. drops repeats of the same alert within DUPLICATE_SUPPRESSION_SECONDS,
  2. prints the alert on the screen,
  3. saves it in the SQLite database.
"""
import logging
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Optional

# Alert types and levels exactly as written in synopsis Table 11.1 / 10.2.
PORT_SCAN = "Port Scan"
ARP_SPOOFING = "ARP Spoofing"
LEVEL_MEDIUM = "Medium"
LEVEL_HIGH = "High"
LEVEL_CRITICAL = "Critical"

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"  # how alert_time is stored in the database

logger = logging.getLogger("netwatch.alerts")


@dataclass(frozen=True)
class Alert:
    """One security alert. Fields match the 'alerts' table (Table 11.1)."""

    timestamp: float          # capture time of the packet that triggered it
    alert_type: str           # "Port Scan" or "ARP Spoofing"
    level: str                # "Medium", "High" or "Critical"
    attacker_ip: Optional[str]
    attacker_mac: Optional[str]
    target_ip: Optional[str]
    details: str
    # Time of the first packet of this attack (used only to measure how fast
    # the alert was raised - non-functional requirement "Speed"). Not stored.
    evidence_start: Optional[float] = None

    @property
    def alert_time(self) -> str:
        return datetime.fromtimestamp(self.timestamp).strftime(TIME_FORMAT)

    @property
    def suppression_key(self) -> tuple:
        """What makes two alerts 'the same alert from the same attacker'."""
        # For ARP spoofing the attacker's IP may be unknown, but the MAC is
        # always known, so the MAC identifies the attacker.
        attacker = self.attacker_mac if self.alert_type == ARP_SPOOFING else self.attacker_ip
        return (self.alert_type, attacker, self.target_ip)


# Terminal colours (ANSI codes). Used only when printing to a real terminal.
_COLOURS = {LEVEL_CRITICAL: "\033[1;31m", LEVEL_HIGH: "\033[1;33m", LEVEL_MEDIUM: "\033[1;36m"}
_RESET = "\033[0m"


def format_alert(alert: Alert, colour: bool = False) -> str:
    """Build the one-line text shown in the terminal."""
    level = f"[{alert.level.upper()}]"
    if colour:
        level = f"{_COLOURS.get(alert.level, '')}{level}{_RESET}"
    return (
        f"{level} {alert.alert_time} {alert.alert_type} | "
        f"attacker {alert.attacker_ip or 'Unknown'} ({alert.attacker_mac or 'Unknown'}) "
        f"-> target {alert.target_ip or 'Unknown'} | {alert.details}"
    )


class AlertManager:
    """Suppresses duplicates, prints and saves alerts."""

    def __init__(self, database, suppression_seconds: float,
                 printer: Callable[[str], None] = print,
                 clock: Callable[[], float] = time.time):
        self.database = database
        self.suppression_seconds = suppression_seconds
        self.printer = printer
        self.clock = clock
        self._last_recorded = {}   # suppression_key -> timestamp of last saved alert
        self.recorded_count = 0
        self.suppressed_count = 0
        self._use_colour = printer is print and sys.stdout.isatty()

    def handle(self, alert: Alert) -> bool:
        """Record the alert unless it repeats one saved less than a minute ago.

        Returns True if the alert was printed and saved, False if suppressed.
        """
        key = alert.suppression_key
        last = self._last_recorded.get(key)
        if last is not None and alert.timestamp - last < self.suppression_seconds:
            self.suppressed_count += 1
            return False

        self._last_recorded[key] = alert.timestamp
        self.printer(format_alert(alert, colour=self._use_colour))
        alert_id = self.database.insert_alert(alert)
        self.recorded_count += 1

        # Speed measurement for the "alert within 10 seconds" requirement.
        processing_delay = max(0.0, self.clock() - alert.timestamp)
        if alert.evidence_start is not None:
            logger.info(
                "Alert #%s recorded: %s %s | first attack packet -> trigger packet: %.3f s | "
                "trigger packet -> alert saved: %.3f s",
                alert_id, alert.level, alert.alert_type,
                alert.timestamp - alert.evidence_start, processing_delay,
            )
        else:
            logger.info("Alert #%s recorded: %s %s | trigger packet -> alert saved: %.3f s",
                        alert_id, alert.level, alert.alert_type, processing_delay)
        return True
