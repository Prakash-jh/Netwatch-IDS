"""Alert Module: duplicate suppression, terminal output and saving alerts."""
from .alert_manager import (
    ARP_SPOOFING,
    LEVEL_CRITICAL,
    LEVEL_HIGH,
    LEVEL_MEDIUM,
    PORT_SCAN,
    Alert,
    AlertManager,
    format_alert,
)

__all__ = [
    "ARP_SPOOFING", "LEVEL_CRITICAL", "LEVEL_HIGH", "LEVEL_MEDIUM", "PORT_SCAN",
    "Alert", "AlertManager", "format_alert",
]
