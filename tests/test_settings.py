"""Settings file checks (FR-07)."""
import config
from app import validate_settings
from conftest import make_settings


def test_shipped_config_is_valid():
    assert validate_settings(config) == []


def test_shipped_limits_match_synopsis_table_9_3():
    assert config.PORT_SCAN_THRESHOLD == 20
    assert config.PORT_SCAN_WINDOW_SECONDS == 10
    assert config.DUPLICATE_SUPPRESSION_SECONDS == 60
    assert config.GATEWAY_IP == "192.168.56.1"


def test_bad_values_are_reported():
    bad = make_settings(PORT_SCAN_THRESHOLD=0, GATEWAY_IP="10.0.0.1", GATEWAY_MAC="xyz",
                        TRUSTED_DEVICES=[{"name": "no address"}, {"ip": "1.2.3"}])
    problems = " | ".join(validate_settings(bad))
    for word in ["PORT_SCAN_THRESHOLD", "not inside LAB_SUBNET", "GATEWAY_MAC",
                 "entry 1 needs", "entry 2: '1.2.3'"]:
        assert word in problems
