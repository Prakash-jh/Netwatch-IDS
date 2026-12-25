"""Start-up behaviour of app.py (found while checking the README on a clean Ubuntu)."""
import logging

import app


def test_unwritable_log_file_does_not_crash(tmp_path, monkeypatch):
    """A log file created by an earlier 'sudo' run belongs to root; a later run
    without sudo must keep working (logging to the screen only)."""
    from logging import handlers

    def refuse(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(handlers, "RotatingFileHandler", refuse)
    monkeypatch.setattr(app, "RotatingFileHandler", refuse)
    root = logging.getLogger()
    before = list(root.handlers)
    try:
        app.setup_logging(tmp_path / "logs" / "netwatch.log")      # must not raise
        added = [h for h in root.handlers if h not in before]
        assert len(added) == 1 and isinstance(added[0], logging.StreamHandler)
    finally:
        for h in list(root.handlers):
            if h not in before:
                root.removeHandler(h)


def test_missing_pcap_file_is_reported(tmp_path, capsys):
    assert app.main(["--pcap", str(tmp_path / "nothing.pcap"), "--no-dashboard"]) == 1
    assert "Capture file not found" in capsys.readouterr().out


def test_bad_settings_stop_start_up(monkeypatch, capsys):
    monkeypatch.setattr(app.config, "PORT_SCAN_THRESHOLD", 0)
    assert app.main(["--pcap", "x.pcap", "--no-dashboard"]) == 2
    assert "PORT_SCAN_THRESHOLD" in capsys.readouterr().out
