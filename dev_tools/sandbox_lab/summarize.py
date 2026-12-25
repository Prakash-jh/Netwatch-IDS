"""
Reads the evidence saved by run_lab.sh (databases, logs, pcaps, dashboard HTML)
and decides PASS / FAIL for every case against the expected result from the
synopsis (Table 16.1) and our plan. Writes results.json and RESULTS.md.
"""
import json
import re
import sqlite3
import sys
import time
from datetime import datetime
from pathlib import Path

OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "/results")
KALI_IP, KALI_MAC = "192.168.56.20", "08:00:27:3a:9c:11"
VIC_IP, IDS_IP = "192.168.56.30", "192.168.56.1"

LOG_LINE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.(\d{3}) INFO netwatch\.alerts: "
                      r"Alert #(\d+) recorded: (\w+) (.+?) \|(.*)$")


def read(path):
    p = OUT / path
    return p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""


def db_rows(case):
    path = OUT / "db" / f"{case}.db"
    if not path.exists():
        return None, None
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    alerts = [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY alert_id")]
    devices = [dict(r) for r in conn.execute("SELECT * FROM devices ORDER BY ip_address")]
    conn.close()
    return alerts, devices


def latencies(case):
    """Seconds from attack start to each alert being saved (same clock)."""
    start_text = read(f"logs/{case}.attack_start").strip()
    result = []
    for line in read(f"logs/{case}.netwatch.log").splitlines():
        m = LOG_LINE.match(line)
        if not m:
            continue
        saved = time.mktime(datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").timetuple()) + int(m.group(2)) / 1000
        entry = {"alert_id": int(m.group(3)), "saved_at": f"{m.group(1)}.{m.group(2)}", "extra": m.group(6).strip()}
        if start_text:
            entry["seconds_after_attack_start"] = round(saved - float(start_text), 3)
        result.append(entry)
    return result


def stats_json(case):
    text = read(f"logs/{case}.stats.json")
    try:
        return json.loads(text)
    except ValueError:
        return {}


def count(alerts, alert_type=None, level=None, **match):
    return [a for a in alerts if (alert_type is None or a["alert_type"] == alert_type)
            and (level is None or a["level"] == level)
            and all(a.get(k) == v for k, v in match.items())]


def keep_up(case):
    """NetWatch's packet count vs the packets in tcpdump's capture that match its filter."""
    st = stats_json(case).get("status", {})
    all_pkts = re.search(r"(\d+) packets captured", read(f"logs/{case}.tcpdump.txt"))
    relevant = read(f"logs/{case}.relevant_count").strip()
    if not relevant.isdigit() or st.get("packets_captured") is None:
        return None
    ids_seen, relevant = st["packets_captured"], int(relevant)
    share = ids_seen / relevant * 100 if relevant else 100.0
    total = f"{int(all_pkts.group(1)):,}" if all_pkts else "?"
    text = (f"tcpdump captured {total} packets in total, {relevant:,} of them match the IDS "
            f"capture filter; NetWatch IDS analysed {ids_seen:,} ({share:.1f}%)")
    return share, text


results = []


def record(case, description, expected, actual, passed, evidence=None):
    results.append({"case": case, "description": description, "expected": expected,
                    "actual": actual, "result": "PASS" if passed else "FAIL",
                    "evidence": evidence or {}})


# ------------------------------------------------------------- lab checks
net = read("logs/LV-01-02_network.txt")
if net:
    macs = re.findall(r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})", net)
    lab_macs = {m for m in macs if m.startswith("08:00:27")}
    record("LV-01", "Each lab computer has a different MAC address", "3 different MACs",
           f"{len(lab_macs)} different lab MACs: {', '.join(sorted(lab_macs))}", len(lab_macs) == 3)
    internet_blocked = "exit=0" not in net
    record("LV-02", "Lab is isolated from the internet", "ping 8.8.8.8 from Kali fails",
           "ping failed (no route)" if internet_blocked else "ping SUCCEEDED", internet_blocked)

lv04 = read("logs/LV-04_switch_icmp.txt")
if lv04:
    n4 = len(re.findall(r"ICMP echo", lv04))
    record("LV-04", "Control: learning switch - IDS should NOT see Kali<->Victim unicast pings",
           "0 echo packets seen", f"{n4} echo packets seen", n4 == 0)
lv05 = read("logs/LV-05_hub_icmp.txt")
if lv05:
    n5 = len(re.findall(r"ICMP echo", lv05))
    record("LV-05", "Hub mode (like VirtualBox 'Allow All') - IDS sees Kali<->Victim pings",
           "6 echo packets (3 requests + 3 replies)", f"{n5} echo packets seen", n5 >= 6)
lv07 = read("logs/LV-07_arp.txt")
if lv07:
    n7 = len(re.findall(rf"Reply {re.escape(VIC_IP)} is-at", lv07))
    record("LV-07", "IDS sees the Victim's unicast ARP replies to Kali", ">= 3 replies seen",
           f"{n7} replies seen", n7 >= 3)

# LV-08: packet loss during the TC-02 SYN scan
nmap02 = read("logs/TC-02.nmap.txt")
tcpdump02 = read("logs/TC-02.tcpdump.txt")
if nmap02 and (OUT / "pcaps/TC-02.pcap").exists():
    from scapy.all import IP, TCP, rdpcap
    pkts = rdpcap(str(OUT / "pcaps/TC-02.pcap"))
    syns = sum(1 for p in pkts if p.haslayer(TCP) and p[IP].src == KALI_IP and p[IP].dst == VIC_IP
               and "S" in str(p[TCP].flags) and "A" not in str(p[TCP].flags))
    sent = re.search(r"Raw packets sent: (\d+)", nmap02)
    dropped = re.search(r"(\d+) packets dropped by kernel", tcpdump02)
    sent_n = int(sent.group(1)) if sent else -1
    drop_n = int(dropped.group(1)) if dropped else -1
    record("LV-08", "IDS keeps up with a full-speed scan (no packet loss)",
           "SYNs captured ~= nmap raw packets sent; 0 dropped by kernel",
           f"nmap raw packets sent: {sent_n}; SYN probes captured: {syns}; dropped by kernel: {drop_n}",
           drop_n == 0 and syns >= sent_n - 5)

# -------------------------------------------------------------- test cases
SCANS = {"TC-02": "Nmap SYN scan (-sS)", "TC-02A": "Nmap TCP connect scan (-sT)",
         "TC-02B": "Nmap FIN scan (-sF)", "TC-02C": "Nmap NULL scan (-sN)",
         "TC-02D": "Nmap Xmas scan (-sX)", "TC-03": "Nmap UDP scan (-sU), default timing"}

alerts, devices = db_rows("TC-01")
if alerts is not None:
    st = stats_json("TC-01").get("status", {})
    ips = {d["ip_address"] for d in devices}
    ok = {IDS_IP, KALI_IP, VIC_IP} <= ips and not alerts and st.get("packets_captured", 0) > 0
    record("TC-01", "Start NetWatch IDS; normal pings", "Packets captured, 3 devices listed, no alerts",
           f"{st.get('packets_captured')} packets captured; devices: "
           + ", ".join(f"{d['ip_address']}={d['mac_address']}" for d in devices) + f"; alerts: {len(alerts)}",
           ok)

for case, desc in SCANS.items():
    alerts, devices = db_rows(case)
    if alerts is None:
        continue
    scans = count(alerts, "Port Scan", "High", attacker_ip=KALI_IP, attacker_mac=KALI_MAC, target_ip=VIC_IP)
    lat = latencies(case)
    first = lat[0]["seconds_after_attack_start"] if lat and "seconds_after_attack_start" in lat[0] else None
    ku = keep_up(case)
    actual = (f"{len(scans)} High 'Port Scan' alert(s), {len(alerts) - len(scans)} other alert(s); "
              + (f"first alert {first:.2f} s after scan start; " if first is not None else "")
              + (f"details: {scans[0]['details']}" if scans else "")
              + (f" [packets: {ku[1]}]" if ku else ""))
    record(case, desc, "Port Scan alert (High), attacker 192.168.56.20 + MAC, target 192.168.56.30, <= 10 s",
           actual, bool(scans) and len(scans) == len(alerts) and first is not None and first <= 10,
           {"latency": lat, "alerts": alerts})

ARP_CASES = {
    "TC-04": ("arpspoof pretends to be the router", "Critical", IDS_IP, None),
    "TC-05": ("arpspoof pretends to be the victim", "Medium", VIC_IP, None),
    "ST-02": ("Continuous gateway spoofing for 150 s (once-per-minute rule)", "Critical", IDS_IP, 3),
    "ST-04": ("Spoofing started BEFORE the IDS (GATEWAY_MAC configured)", "Critical", IDS_IP, None),
    "TC-07B": ("Trusted device pretends to be the gateway (decision D3)", "Critical", IDS_IP, None),
}
for case, (desc, level, target, exact) in ARP_CASES.items():
    alerts, _ = db_rows(case)
    if alerts is None:
        continue
    hits = count(alerts, "ARP Spoofing", level, attacker_mac=KALI_MAC, target_ip=target)
    lat = latencies(case)
    first = lat[0]["seconds_after_attack_start"] if lat and "seconds_after_attack_start" in lat[0] else None
    ok = bool(hits) and len(hits) == len(alerts) and (exact is None or len(hits) == exact)
    if case not in ("ST-02", "ST-04"):
        ok = ok and first is not None and first <= 10
    expected = (f"{'exactly ' + str(exact) if exact else '>= 1'} '{level}' ARP Spoofing alert(s), "
                f"target {target}, attacker MAC {KALI_MAC}")
    actual = (f"{len(hits)} {level} alert(s), {len(alerts) - len(hits)} other; "
              + (f"first alert {first:.2f} s after attack start; " if first is not None else "")
              + (f"attacker IP {hits[0]['attacker_ip']}; details: {hits[0]['details']}" if hits else ""))
    record(case, desc, expected, actual, ok, {"latency": lat, "alerts": alerts})

alerts, _ = db_rows("TC-06")
if alerts is not None:
    st = stats_json("TC-06").get("status", {})
    devices = db_rows("TC-06")[1]
    record("TC-06", "Normal use: browsing, downloads, file copies, pings", "No alerts",
           f"{st.get('packets_captured')} packets captured; {len(devices)} devices; {len(alerts)} alert(s)",
           not alerts, {"alerts": alerts})

if alerts is not None:
    ku = keep_up("TC-06")
    if ku:
        record("ST-05", "IDS keeps up with 30 minutes of busy normal traffic",
               ">= 99% of the packets it needs reach NetWatch IDS", ku[1], ku[0] >= 99)

alerts, _ = db_rows("ST-06")
if alerts is not None:
    scans = count(alerts, "Port Scan", "High", attacker_ip=KALI_IP, target_ip=VIC_IP)
    lat = latencies("ST-06")
    first = lat[0]["seconds_after_attack_start"] if lat and "seconds_after_attack_start" in lat[0] else None
    ku = keep_up("ST-06")
    record("ST-06", "SYN scan hidden inside busy download traffic",
           "Port Scan alert (High) <= 10 s, no other alerts, >= 99% of needed packets analysed",
           f"{len(scans)} High alert(s), {len(alerts) - len(scans)} other; "
           + (f"first alert {first:.2f} s after scan start; " if first is not None else "")
           + (ku[1] if ku else ""),
           bool(scans) and len(scans) == len(alerts) and first is not None and first <= 10
           and ku is not None and ku[0] >= 99, {"latency": lat, "alerts": alerts})

kali_log = read("logs/LAB-SCRIPTS.kali.txt")
if kali_log:
    evidence = read("lab_scripts/alerts.txt")
    files = sorted(p.name for p in (OUT / "lab_scripts").glob("*")) if (OUT / "lab_scripts").exists() else []
    checks = {
        "kali_script_ran_TC-02": "Case TC-02 - attack finished" in kali_log,
        "kali_script_ran_TC-04": "Case TC-04 - attack finished" in kali_log,
        "kali_script_rejects_unknown_case": "Unknown case 'BOGUS'" in kali_log,
        "evidence_has_port_scan": "alert_type=Port Scan" in evidence,
        "evidence_has_critical_arp": "alert_type=ARP Spoofing" in evidence and "level=Critical" in evidence,
        "evidence_files": all(f in files for f in ("alerts.txt", "devices.txt", "stats.json",
                                                   "dashboard.html", "netwatch.log", "netwatch.db")),
    }
    record("LAB-SCRIPTS", "VirtualBox helper scripts lab/kali_attacks.sh + lab/ids_save_evidence.sh",
           "attacks run, unknown case refused, evidence files saved with the alerts",
           ", ".join(f"{k}={v}" for k, v in checks.items()), all(checks.values()))

alerts, _ = db_rows("TC-07")
if alerts is not None:
    st = stats_json("TC-07").get("status", {})
    ignored = st.get("ignored_trusted_packets", 0)
    record("TC-07", "SYN scan from a trusted device", "No alert; packets ignored as trusted",
           f"{len(alerts)} alert(s); {ignored} packets ignored because the sender is trusted",
           not alerts and ignored > 0)

alerts, devices = db_rows("TC-08")
if alerts is not None:
    data = stats_json("TC-08")
    html = read("html/TC-08.html")
    conn = sqlite3.connect(OUT / "db/TC-08.db")
    db_total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    conn.close()
    checks = {
        "api_total_matches_db": data.get("stats", {}).get("total_alerts") == db_total,
        "all_alert_rows_shown": all(a["details"] in html for a in alerts),
        "all_devices_shown": all(d["mac_address"] in html for d in devices),
        "levels_shown": all(lv in html for lv in {a["level"] for a in alerts}),
        "auto_refresh_tag": 'http-equiv="refresh"' in html,
    }
    levels = sorted({a["level"] for a in alerts})
    record("TC-08", "Dashboard shows latest alerts and the device list",
           "Counts = database; every alert, device and level shown; auto-refresh present",
           f"{db_total} alerts ({', '.join(levels)}), {len(devices)} devices; checks: "
           + ", ".join(f"{k}={v}" for k, v in checks.items()),
           bool(alerts) and all(checks.values()), {"checks": checks})

# ST-01 speed requirement summary
speed = [(r["case"], r["evidence"]["latency"][0]["seconds_after_attack_start"])
         for r in results if r["evidence"].get("latency")
         and "seconds_after_attack_start" in r["evidence"]["latency"][0]
         and r["case"] not in ("ST-02", "ST-04")]
if speed:
    import os
    refresh = float(os.environ.get("REFRESH", "5"))
    worst = max(s for _, s in speed)
    record("ST-01", "Speed: alert within 10 s of the attack starting (Table 12.2)",
           f"detection + dashboard refresh ({refresh:g} s) <= 10 s",
           "; ".join(f"{c}: {s:.2f} s" for c, s in speed)
           + f" / worst {worst:.2f} s + {refresh:g} s refresh = {worst + refresh:.2f} s",
           worst + refresh <= 10)

(OUT / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
lines = ["# Sandbox lab results", "",
         "Generated by `dev_tools/sandbox_lab/summarize.py` from real packets captured in the",
         "Docker sandbox lab (network namespaces). **Not** the VirtualBox lab.", "",
         "| Case | Description | Expected | Actual | Result |", "|---|---|---|---|---|"]
for r in results:
    actual = r["actual"].replace("|", "/")
    lines.append(f"| {r['case']} | {r['description']} | {r['expected']} | {actual} | **{r['result']}** |")
passed = sum(r["result"] == "PASS" for r in results)
lines += ["", f"**{passed} of {len(results)} checks passed.**"]
(OUT / "RESULTS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
