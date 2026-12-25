"""Alert and Database Module tests (synopsis 8.5, 11.4, FR-05)."""
import sqlite3

import pytest

from alerts import Alert, format_alert
from conftest import KALI_IP, KALI_MAC, T0, VICTIM_IP


def make_alert(t=T0, alert_type="Port Scan", level="High", target=VICTIM_IP, attacker_ip=KALI_IP):
    return Alert(timestamp=t, alert_type=alert_type, level=level, attacker_ip=attacker_ip,
                 attacker_mac=KALI_MAC, target_ip=target, details="21 different ports contacted")


# ------------------------------------------------------------------ database
def test_database_has_exactly_the_two_tables(database):
    conn = sqlite3.connect(database.path)
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    conn.close()
    assert tables == {"alerts", "devices"}


def test_alert_columns_match_table_11_1(database):
    conn = sqlite3.connect(database.path)
    alert_cols = [r[1] for r in conn.execute("PRAGMA table_info(alerts)")]
    device_cols = [r[1] for r in conn.execute("PRAGMA table_info(devices)")]
    conn.close()
    assert alert_cols == ["alert_id", "alert_time", "alert_type", "level", "attacker_ip",
                          "attacker_mac", "target_ip", "details"]
    assert device_cols == ["ip_address", "mac_address", "first_seen"]


@pytest.mark.parametrize("bad", [dict(alert_type="Ping"), dict(level="high"), dict(level="Low")])
def test_invalid_type_or_level_is_rejected(database, bad):
    with pytest.raises(sqlite3.IntegrityError):
        database.insert_alert(make_alert(**bad))


def test_insert_and_read_alert(database):
    alert_id = database.insert_alert(make_alert())
    row = database.get_recent_alerts()[0]
    assert row["alert_id"] == alert_id
    assert row["alert_type"] == "Port Scan" and row["level"] == "High"
    assert row["attacker_ip"] == KALI_IP and row["attacker_mac"] == KALI_MAC
    assert row["target_ip"] == VICTIM_IP
    assert len(row["alert_time"]) == 19          # 'YYYY-MM-DD HH:MM:SS'


def test_recent_alerts_newest_first(database):
    for i in range(3):
        database.insert_alert(make_alert(t=T0 + i))
    ids = [r["alert_id"] for r in database.get_recent_alerts()]
    assert ids == sorted(ids, reverse=True)


def test_device_keeps_first_mac(database):
    assert database.add_device("192.168.56.30", "08:00:27:00:00:30", T0) is True
    assert database.add_device("192.168.56.30", "08:00:27:ff:ff:ff", T0 + 5) is False
    assert database.load_devices() == {"192.168.56.30": "08:00:27:00:00:30"}


def test_stats(database):
    database.insert_alert(make_alert())
    database.insert_alert(make_alert(alert_type="ARP Spoofing", level="Critical"))
    database.insert_alert(make_alert(alert_type="ARP Spoofing", level="Medium"))
    database.add_device("192.168.56.1", "08:00:27:00:00:01", T0)
    assert database.get_stats() == {
        "total_alerts": 3, "port_scan_alerts": 1, "arp_spoofing_alerts": 2, "devices": 1,
        "critical": 1, "high": 1, "medium": 1,
    }


# --------------------------------------------------------------- alert module
def test_alert_is_printed_and_saved(alert_manager, database, printed):
    assert alert_manager.handle(make_alert()) is True
    assert len(printed) == 1
    assert "[HIGH]" in printed[0] and KALI_IP in printed[0] and VICTIM_IP in printed[0]
    assert database.get_stats()["total_alerts"] == 1


def test_same_alert_within_one_minute_is_suppressed(alert_manager, database):
    assert alert_manager.handle(make_alert(t=T0)) is True
    assert alert_manager.handle(make_alert(t=T0 + 30)) is False
    assert alert_manager.handle(make_alert(t=T0 + 59.9)) is False
    assert alert_manager.handle(make_alert(t=T0 + 60)) is True
    assert database.get_stats()["total_alerts"] == 2
    assert alert_manager.suppressed_count == 2


def test_continuous_attack_gives_one_alert_per_minute(alert_manager):
    """An attack repeating every 2 s for 150 s -> alerts at 0, 60, 120 s."""
    results = [alert_manager.handle(make_alert(t=T0 + s)) for s in range(0, 151, 2)]
    assert sum(results) == 3


def test_different_target_or_type_is_not_suppressed(alert_manager):
    assert alert_manager.handle(make_alert()) is True
    assert alert_manager.handle(make_alert(target="192.168.56.40")) is True
    assert alert_manager.handle(make_alert(alert_type="ARP Spoofing", level="Medium")) is True


def test_format_alert_text():
    text = format_alert(make_alert())
    assert text.startswith("[HIGH] ")
    assert "Port Scan | attacker 192.168.56.20 (08:00:27:3a:9c:11) -> target 192.168.56.30" in text
