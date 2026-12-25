"""
Web Dashboard Module (synopsis section 8.6).

A small Flask web application with ONE page that shows:
  * system status,
  * metric cards: total alerts, port scan alerts, ARP spoofing alerts, devices,
  * the latest alerts with their severity,
  * the devices seen on the network.
The page reloads itself every few seconds (config.DASHBOARD_REFRESH_SECONDS).

The dashboard only READS the database; it never changes it.
"""
from datetime import datetime

from flask import Flask, jsonify, render_template

import config

DISPLAY_FORMAT = "%d-%m-%Y %H:%M:%S"   # same style as synopsis Table 7.1
STORED_FORMAT = "%Y-%m-%d %H:%M:%S"


def display_time(value) -> str:
    """'2026-12-04 14:32:08' (or a Unix time) -> '04-12-2026 14:32:08'."""
    if value is None or value == "":
        return "-"
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value).strftime(DISPLAY_FORMAT)
        return datetime.strptime(str(value), STORED_FORMAT).strftime(DISPLAY_FORMAT)
    except ValueError:
        return str(value)


def create_app(database, status_provider, settings=config) -> Flask:
    """Build the Flask app.

    database        - a database.Database object (read-only use)
    status_provider - function returning a dict describing the capture status
    """
    app = Flask(
        __name__,
        template_folder=str(config.BASE_DIR / "templates"),
        static_folder=str(config.BASE_DIR / "static"),
    )
    app.add_template_filter(display_time, "display_time")

    trusted_ips = {e.get("ip") for e in settings.TRUSTED_DEVICES if e.get("ip")}
    trusted_macs = {e.get("mac", "").lower() for e in settings.TRUSTED_DEVICES if e.get("mac")}

    @app.route("/")
    def index():
        devices = database.get_devices()
        for device in devices:
            device["is_gateway"] = device["ip_address"] == settings.GATEWAY_IP
            device["is_trusted"] = (device["ip_address"] in trusted_ips
                                    or device["mac_address"].lower() in trusted_macs)
        return render_template(
            "dashboard.html",
            stats=database.get_stats(),
            alerts=database.get_recent_alerts(settings.RECENT_ALERTS_LIMIT),
            devices=devices,
            status=status_provider(),
            refresh_seconds=settings.DASHBOARD_REFRESH_SECONDS,
            alerts_limit=settings.RECENT_ALERTS_LIMIT,
            now=datetime.now().strftime(DISPLAY_FORMAT),
        )

    @app.route("/api/stats")
    def api_stats():
        """Same numbers as the metric cards, as JSON (used for testing)."""
        return jsonify(stats=database.get_stats(), status=status_provider())

    return app
