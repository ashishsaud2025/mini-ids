"""Deterministic tests for the CLI output/entry-point layer.

The packet input, rule loading, and matching are exercised in their own test
files; here we cover the CLI glue itself (AlertPrinter formatting, _run's
wiring, main's argument/error handling) using monkeypatched fakes so no real
capture, rules file, or Scapy privileges are needed.
"""

import datetime as dt
import json

import pytest

from src.capture import PacketCaptureError
from src.cli import AlertPrinter, _run, main
from src.engine import Match
from src.rule_loader import RuleError


def packet(ts, protocol="tcp", src="1.1.1.1", dst="2.2.2.2", **kwargs):
    base = {
        "timestamp": ts,
        "protocol": protocol,
        "src": src,
        "dst": dst,
        "dst_port": None,
        "src_port": None,
        "payload": b"",
        "payload_len": 0,
    }
    base.update(kwargs)
    return base


def _match(ts=100.0, rule=None, detail=None, src="1.1.1.1", dst="2.2.2.2", src_port=12345, dst_port=21):
    if rule is None:
        rule = {
            "name": "FTP",
            "protocol": "tcp",
            "port": 21,
            "payload_contains": ["USER", "PASS"],
            "severity": "high",
        }
    if detail is None:
        detail = {"matched": "stateless", "payload_len": 6}
    pkt = packet(
        ts,
        protocol="tcp",
        src=src,
        dst=dst,
        src_port=src_port,
        dst_port=dst_port,
        payload=b"USER x",
        payload_len=6,
    )
    return Match(rule, pkt, detail)


RULES = [
    {
        "name": "FTP",
        "protocol": "tcp",
        "port": 21,
        "payload_contains": ["USER"],
        "severity": "high",
    }
]


class FakeLoader:
    def __init__(self, path):
        self.path = path

    def load_rules(self):
        return RULES


class FakeEngine:
    def __init__(self, matches):
        self._matches = matches

    def analyze_packet(self, _pkt):
        return self._matches


def iter_fake_packets():
    yield packet(100.0, protocol="tcp", src="1.1.1.1", dst="2.2.2.2")
    yield packet(200.0, protocol="tcp", src="1.1.1.1", dst="2.2.2.2")


# AlertPrinter
def test_alert_printer_prints_human_readable_line_with_ts(capsys):
    printer = AlertPrinter()
    printer.print_alert(_match(1650000000.0))

    out = capsys.readouterr().out
    assert "ALERT: FTP" in out
    assert "severity=high" in out
    assert "protocol=tcp" in out
    assert "1.1.1.1:12345 -> 2.2.2.2:21" in out
    assert "stateless" in out


def test_alert_printer_no_ports_and_missing_ips(capsys):
    printer = AlertPrinter()
    printer.print_alert(_match(src=None, dst=None, src_port=None, dst_port=None))

    out = capsys.readouterr().out
    assert " ? -> ? " in out  # _format_ip renders None as '?'


def test_alert_printer_handles_datetime_timestamp():
    printer = AlertPrinter()
    printer.print_alert(_match(dt.datetime(2026, 1, 2, 3, 4, 5)))


def test_alert_printer_writes_jsonl(capsys, tmp_path):
    log_file = tmp_path / "alerts.jsonl"
    printer = AlertPrinter()
    with open(log_file, "w", encoding="utf-8") as fh:
        printer.print_alert(_match(1650000000.0), log_file=fh)

    line = json.loads(log_file.read_text(encoding="utf-8").strip())
    assert line["rule_name"] == "FTP"
    assert line["severity"] == "high"
    assert line["src"] == "1.1.1.1"
    assert line["dst"] == "2.2.2.2"
    assert line["src_port"] == 12345
    assert line["dst_port"] == 21
    assert line["detail"]["matched"] == "stateless"
    # timestamp is serialized as an ISO string, not a float
    assert isinstance(line["timestamp"], str)


def test_alert_printer_jsonl_none_timestamp(tmp_path):
    """A missing timestamp must serialize to null, not crash."""
    log_file = tmp_path / "alerts.jsonl"
    printer = AlertPrinter()
    with open(log_file, "w", encoding="utf-8") as fh:
        printer.print_alert(_match(ts=None), log_file=fh)

    line = json.loads(log_file.read_text(encoding="utf-8").strip())
    assert line["timestamp"] is None


def test_alert_printer_handles_invalid_timestamp(capsys):
    # float('nan') makes datetime.fromtimestamp() raise ValueError on every
    # platform (out-of-range), which AlertPrinter must swallow.
    printer = AlertPrinter()
    printer.print_alert(_match(ts=float("nan")))

    assert "<no-timestamp>" in capsys.readouterr().out


def test_alert_printer_timezone_naive_local():
    """AlertPrinter must emit a timezone-naive local timestamp (see README)."""
    printer = AlertPrinter()
    line = printer._format_timestamp(0.0)
    assert dt.datetime.fromisoformat(line).tzinfo is None


# _run
def test_run_wires_loader_engine_and_printer(monkeypatch, tmp_path):
    monkeypatch.setattr("src.cli.RuleLoader", FakeLoader)
    monkeypatch.setattr("src.cli.IntrusionDetectionEngine", lambda rules: FakeEngine([_match()]))
    monkeypatch.setattr("src.cli.AlertPrinter", _CapturingPrinter)

    log_path = tmp_path / "alerts.jsonl"
    _run(str(tmp_path / "rules.yaml"), str(log_path), iter_fake_packets())

    assert _CapturingPrinter.calls == 2  # one alert per packet
    # _run also wrote both alerts to the JSONL file via builtin open().
    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["rule_name"] == "FTP"


def test_run_without_log(monkeypatch, tmp_path):
    """log_path=None must skip the JSONL writer entirely."""
    monkeypatch.setattr("src.cli.RuleLoader", FakeLoader)
    monkeypatch.setattr("src.cli.IntrusionDetectionEngine", lambda rules: FakeEngine([]))
    monkeypatch.setattr("src.cli.AlertPrinter", _CapturingPrinter)

    _run(str(tmp_path / "rules.yaml"), None, iter_fake_packets())

    assert _CapturingPrinter.calls == 0


# main()
def test_main_pcap_replay(monkeypatch, tmp_path):
    monkeypatch.setattr("src.cli.RuleLoader", FakeLoader)
    monkeypatch.setattr("src.cli.IntrusionDetectionEngine", lambda rules: FakeEngine([]))
    monkeypatch.setattr("src.cli.AlertPrinter", _CapturingPrinter)
    monkeypatch.setattr("src.cli.PacketCapture", lambda mode, source: _FakeCapture())

    ret = main(["--rules", str(tmp_path / "rules.yaml"), "--pcap", "x.pcap"])
    assert ret == 0


def test_main_live_mode(monkeypatch, tmp_path):
    monkeypatch.setattr("src.cli.RuleLoader", FakeLoader)
    monkeypatch.setattr("src.cli.IntrusionDetectionEngine", lambda rules: FakeEngine([]))
    monkeypatch.setattr("src.cli.AlertPrinter", _CapturingPrinter)
    monkeypatch.setattr("src.cli.PacketCapture", lambda mode, source: _FakeCapture())

    ret = main(["--rules", str(tmp_path / "rules.yaml"), "--live", "eth0"])
    assert ret == 0


def test_main_requires_pcap_or_live():
    with pytest.raises(SystemExit) as exc:
        main(["--rules", "rules.yaml"])
    assert exc.value.code == 2


def test_main_rejects_both_pcap_and_live():
    with pytest.raises(SystemExit) as exc:
        main(["--rules", "rules.yaml", "--pcap", "x.pcap", "--live", "eth0"])
    assert exc.value.code == 2


def test_main_capture_error_returns_1(monkeypatch, tmp_path):
    def boom(mode, source):
        raise PacketCaptureError("bad")

    monkeypatch.setattr("src.cli.PacketCapture", boom)

    ret = main(["--rules", str(tmp_path / "rules.yaml"), "--pcap", "x.pcap"])
    assert ret == 1


def test_main_rule_error_returns_2(monkeypatch, tmp_path):
    class BadLoader:
        def __init__(self, path):
            pass

        def load_rules(self):
            raise RuleError("bad rule")

    monkeypatch.setattr("src.cli.RuleLoader", BadLoader)
    monkeypatch.setattr("src.cli.PacketCapture", lambda mode, source: _FakeCapture())

    ret = main(["--rules", str(tmp_path / "rules.yaml"), "--pcap", "x.pcap"])
    assert ret == 2


def test_main_missing_rules_file_returns_3(monkeypatch, tmp_path):
    class RealLoader:
        def __init__(self, path):
            self.path = path

        def load_rules(self):
            raise FileNotFoundError(self.path)

    monkeypatch.setattr("src.cli.RuleLoader", RealLoader)
    monkeypatch.setattr("src.cli.PacketCapture", lambda mode, source: _FakeCapture())

    ret = main(
        [
            "--rules",
            str(tmp_path / "does-not-exist.yaml"),
            "--pcap",
            "x.pcap",
        ]
    )
    assert ret == 3


def test_main_keyboard_interrupt_returns_130(monkeypatch, tmp_path):
    class EagerLoader:
        def __init__(self, path):
            pass

        def load_rules(self):
            raise KeyboardInterrupt()

    monkeypatch.setattr("src.cli.RuleLoader", EagerLoader)
    monkeypatch.setattr("src.cli.PacketCapture", lambda mode, source: _FakeCapture())

    ret = main(["--rules", str(tmp_path / "rules.yaml"), "--pcap", "x.pcap"])
    assert ret == 130


class _FakeCapture:
    def __iter__(self):
        return iter_fake_packets()


class _CapturingPrinter:
    calls = 0

    def __init__(self):
        _CapturingPrinter.calls = 0

    def print_alert(self, _match, log_file=None):
        _CapturingPrinter.calls += 1
        if log_file is not None:
            log_file.write(json.dumps({"rule_name": _match.rule["name"]}) + "\n")
            log_file.flush()
