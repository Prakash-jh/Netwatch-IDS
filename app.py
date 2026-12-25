"""
NetWatch IDS - main program.

Starts all six modules in order:
  1. Database          (create tables if needed)
  2. Alert Module      (duplicate suppression, print, save)
  3. Detection Engine  (Packet Reader + Port Scan + ARP Spoofing detectors)
  4. Packet Capture    (background thread, Scapy)
  5. Web Dashboard     (Flask, http://127.0.0.1:5000)

Usage on the Ubuntu IDS VM (packet capture needs administrator rights):
    sudo ./venv/bin/python app.py                       # live capture + dashboard
    sudo ./venv/bin/python app.py --interface enp0s8    # choose the adapter
    sudo ./venv/bin/python app.py --no-dashboard        # terminal alerts only

Testing with a saved capture file (no sudo needed, works on Windows too):
    python app.py --pcap capture.pcap                   # replay, then show dashboard
"""
import argparse
import ipaddress
import logging
import os
import re
import sys
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

import config
from alerts import AlertManager
from capture import CaptureError, PacketCapture, own_mac_if_gateway
from database import Database
from detectors import DetectionEngine

MAC_PATTERN = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
logger = logging.getLogger("netwatch")


# ---------------------------------------------------------------- settings
def validate_settings(settings) -> list:
    """Return a list of problems found in config.py (empty list = all good)."""
    problems = []
    if not isinstance(settings.PORT_SCAN_THRESHOLD, int) or settings.PORT_SCAN_THRESHOLD < 1:
        problems.append("PORT_SCAN_THRESHOLD must be a whole number >= 1")
    if not isinstance(settings.PORT_SCAN_WINDOW_SECONDS, (int, float)) or settings.PORT_SCAN_WINDOW_SECONDS <= 0:
        problems.append("PORT_SCAN_WINDOW_SECONDS must be a number > 0")
    if settings.DUPLICATE_SUPPRESSION_SECONDS < 0:
        problems.append("DUPLICATE_SUPPRESSION_SECONDS must be >= 0")
    try:
        network = ipaddress.ip_network(settings.LAB_SUBNET, strict=False)
    except ValueError:
        problems.append(f"LAB_SUBNET '{settings.LAB_SUBNET}' is not a valid network")
        network = None
    try:
        gateway = ipaddress.ip_address(settings.GATEWAY_IP)
        if network is not None and gateway not in network:
            problems.append(f"GATEWAY_IP {settings.GATEWAY_IP} is not inside LAB_SUBNET {settings.LAB_SUBNET}")
    except ValueError:
        problems.append(f"GATEWAY_IP '{settings.GATEWAY_IP}' is not a valid IP address")
    if settings.GATEWAY_MAC and not MAC_PATTERN.match(settings.GATEWAY_MAC):
        problems.append(f"GATEWAY_MAC '{settings.GATEWAY_MAC}' must look like 08:00:27:12:34:56 (or be empty)")
    for number, entry in enumerate(settings.TRUSTED_DEVICES, start=1):
        if not isinstance(entry, dict) or not (entry.get("ip") or entry.get("mac")):
            problems.append(f"TRUSTED_DEVICES entry {number} needs an 'ip' and/or a 'mac'")
            continue
        if entry.get("ip"):
            try:
                ipaddress.ip_address(entry["ip"])
            except ValueError:
                problems.append(f"TRUSTED_DEVICES entry {number}: '{entry['ip']}' is not a valid IP")
        if entry.get("mac") and not MAC_PATTERN.match(entry["mac"]):
            problems.append(f"TRUSTED_DEVICES entry {number}: '{entry['mac']}' is not a valid MAC")
    return problems


# ----------------------------------------------------------------- logging
class _HideAlertDetails(logging.Filter):
    """Alerts are already printed nicely; keep their log lines in the file only."""

    def filter(self, record):
        return not (record.name == "netwatch.alerts" and record.levelno < logging.WARNING)


def setup_logging(log_file: Path) -> None:
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%H:%M:%S"))
    console.addFilter(_HideAlertDetails())
    root.addHandler(console)
    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(log_file, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    except OSError as exc:
        # e.g. the log file was created by an earlier 'sudo' run and belongs to root
        logging.getLogger("netwatch").warning("Cannot write log file %s (%s) - logging to the screen only",
                                              log_file, exc)
        return
    file_handler.setFormatter(logging.Formatter("%(asctime)s.%(msecs)03d %(levelname)s %(name)s: %(message)s",
                                                "%Y-%m-%d %H:%M:%S"))
    root.addHandler(file_handler)
    logging.getLogger("werkzeug").setLevel(logging.WARNING)   # hide one line per page refresh
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)


# -------------------------------------------------------------------- main
def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="NetWatch IDS - detects port scans and ARP spoofing")
    parser.add_argument("--interface", help=f"network adapter to capture on (default from config.py: {config.INTERFACE})")
    parser.add_argument("--pcap", help="analyse a saved capture file instead of live capture (for testing)")
    parser.add_argument("--no-dashboard", action="store_true", help="do not start the web dashboard")
    parser.add_argument("--db", help=f"database file (default: {config.DATABASE_PATH})")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    # Show every alert line immediately, even when output is saved to a file.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    setup_logging(config.LOG_FILE)

    problems = validate_settings(config)
    if problems:
        print("config.py has problems - please fix them:")
        for problem in problems:
            print("  -", problem)
        return 2

    interface = args.interface or config.INTERFACE
    live = args.pcap is None
    if live and hasattr(os, "geteuid") and os.geteuid() != 0:
        print("Packet capture needs administrator rights. Run:\n  sudo ./venv/bin/python app.py")
        return 1
    if not live and not Path(args.pcap).is_file():
        print(f"Capture file not found: {args.pcap}")
        return 1

    gateway_note = ""
    if live and not config.GATEWAY_MAC:
        own_mac = own_mac_if_gateway(interface, config.GATEWAY_IP)
        if own_mac:
            config.GATEWAY_MAC = own_mac
            gateway_note = " (this IDS machine - detected automatically)"

    database = Database(args.db or config.DATABASE_PATH)
    database.init_schema()
    alert_manager = AlertManager(database, config.DUPLICATE_SUPPRESSION_SECONDS)
    engine = DetectionEngine(config, database, alert_manager)

    print("=" * 70)
    print(" NetWatch IDS - Network Intrusion Detection System")
    print("=" * 70)
    print(f" Mode            : {'live capture on ' + interface if live else 'capture file ' + args.pcap}")
    print(f" Port scan rule  : more than {config.PORT_SCAN_THRESHOLD} ports in {config.PORT_SCAN_WINDOW_SECONDS} s -> High")
    print(f" ARP rule        : MAC change -> Critical (gateway {config.GATEWAY_IP}) / Medium (others)")
    print(f" Gateway MAC     : {config.GATEWAY_MAC + gateway_note if config.GATEWAY_MAC else 'not set (first MAC seen is trusted)'}")
    print(f" Trusted devices : {len(config.TRUSTED_DEVICES)}")
    print(f" Known devices   : {len(engine.known_devices)} (loaded from database)")
    print(f" Database        : {database.path}")
    if not args.no_dashboard:
        print(f" Dashboard       : http://{config.DASHBOARD_HOST}:{config.DASHBOARD_PORT}")
    print("=" * 70)

    capture = PacketCapture(interface, config.CAPTURE_FILTER, engine.handle_packet)

    if live:
        try:
            capture.start()
        except CaptureError as exc:
            print(f"Cannot start packet capture:\n{exc}")
            return 1
        mode = f"Live capture on {interface}"
        is_running = lambda: capture.is_running  # noqa: E731
    else:
        started = time.time()
        PacketCapture.read_pcap(args.pcap, engine.handle_packet)
        print(f"Capture file analysed: {engine.packets_captured} packets in {time.time() - started:.2f} s, "
              f"{alert_manager.recorded_count} alert(s) recorded, "
              f"{alert_manager.suppressed_count} repeat(s) suppressed, "
              f"{len(engine.known_devices)} device(s) known.")
        mode = f"Capture file {Path(args.pcap).name} (finished)"
        is_running = lambda: False  # noqa: E731

    def status_provider():
        return {"running": is_running(), "mode": mode, **engine.status()}

    try:
        if not args.no_dashboard:
            from dashboard import create_app
            app = create_app(database, status_provider)
            # use_reloader=False: the reloader would start packet capture twice.
            app.run(host=config.DASHBOARD_HOST, port=config.DASHBOARD_PORT,
                    threaded=True, use_reloader=False, debug=False)
        elif live:
            print("Monitoring... press Ctrl+C to stop.")
            while capture.is_running:
                time.sleep(1)
            print("Packet capture stopped unexpectedly - see logs/netwatch.log")
            return 1
    except KeyboardInterrupt:
        pass
    finally:
        if live:
            capture.stop()
        status = engine.status()
        print(f"\nStopped. Packets captured: {status['packets_captured']}, "
              f"alerts recorded: {status['alerts_recorded']}, "
              f"repeats suppressed: {status['alerts_suppressed']}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
