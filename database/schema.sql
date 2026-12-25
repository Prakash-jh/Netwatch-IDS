-- NetWatch IDS database (synopsis section 11.4, Table 11.1).
-- Exactly two tables: alerts and devices.

-- Every security alert raised by the two detectors.
CREATE TABLE IF NOT EXISTS alerts (
    alert_id     INTEGER PRIMARY KEY AUTOINCREMENT,   -- unique number of each alert
    alert_time   DATETIME NOT NULL,                   -- 'YYYY-MM-DD HH:MM:SS'
    alert_type   TEXT NOT NULL
                 CHECK (alert_type IN ('Port Scan', 'ARP Spoofing')),
    level        TEXT NOT NULL
                 CHECK (level IN ('Medium', 'High', 'Critical')),
    attacker_ip  TEXT,                                -- details of the attacker
    attacker_mac TEXT,
    target_ip    TEXT,                                -- computer that was attacked
    details      TEXT                                 -- e.g. number of ports scanned
);

-- Every device seen on the lab network. The FIRST MAC address seen for an IP
-- is kept; it is the trusted baseline used by the ARP spoofing detector.
CREATE TABLE IF NOT EXISTS devices (
    ip_address   TEXT PRIMARY KEY,                    -- IP address seen on the network
    mac_address  TEXT NOT NULL,                       -- saved MAC address for this IP
    first_seen   DATETIME NOT NULL                    -- when the device was first seen
);
