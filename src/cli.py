"""Command-line entry point for mini-ids.

Usage examples::

    # Replay analysis over a capture file
    python -m src.cli --rules rules.yaml --pcap capture.pcap

    # Also write alerts as JSON Lines
    python -m src.cli --rules rules.yaml --pcap capture.pcap --log alerts.jsonl

    # Live capture (requires root/admin on the interface; see README)
    sudo python -m src.cli --rules rules.yaml --live eth0
"""

import argparse
import datetime as dt
import json
import sys

from src.capture import PacketCapture, PacketCaptureError
from src.engine import IntrusionDetectionEngine
from src.rule_loader import RuleError, RuleLoader


class AlertPrinter:
    """Formats engine matches as human-readable lines and JSONL rows."""

    @staticmethod
    def _to_datetime(ts):
        """Normalize None / datetime / epoch-float into a datetime (or None)."""
        if ts is None:
            return None
        if isinstance(ts, dt.datetime):
            return ts
        try:
            # Packet timestamps are epoch seconds (float) — convert to local time.
            return dt.datetime.fromtimestamp(ts)
        except (ValueError, OverflowError, OSError):
            return None

    @staticmethod
    def _format_timestamp(ts):
        """Render a human-readable local timestamp, e.g. 2026-08-02T06:58:21.123."""
        ts = AlertPrinter._to_datetime(ts)
        if ts is None:
            return "<no-timestamp>"
        return ts.isoformat(timespec="milliseconds")

    @staticmethod
    def _format_ip(ip):
        return str(ip) if ip is not None else "?"

    def print_alert(self, match, log_file=None):
        alert = match.to_alert()
        src = self._format_ip(alert.get("src"))
        dst = self._format_ip(alert.get("dst"))
        src_port = alert.get("src_port")
        dst_port = alert.get("dst_port")

        if src_port is not None:
            src = f"{src}:{src_port}"
        if dst_port is not None:
            dst = f"{dst}:{dst_port}"

        line = (
            f"[{self._format_timestamp(alert.get('timestamp'))}] "
            f"ALERT: {alert['rule_name']} "
            f"(severity={alert['severity']}, protocol={alert['protocol']}) "
            f"{src} -> {dst} | {json.dumps(alert['detail'])}"
        )
        print(line, flush=True)

        if log_file is not None:
            # JSONL: write a parseable ISO-8601 string too (still feedable to
            # datetime.fromisoformat()) so the log reads like the stdout lines.
            ts = self._to_datetime(alert.get("timestamp"))
            if ts is None:
                alert["timestamp"] = None
            else:
                alert["timestamp"] = ts.isoformat(timespec="milliseconds")
            log_file.write(json.dumps(alert) + "\n")
            log_file.flush()


def _run(rules_file, log_path, packet_iter):
    loader = RuleLoader(rules_file)
    rules = loader.load_rules()

    engine = IntrusionDetectionEngine(rules)
    printer = AlertPrinter()

    log_file = open(log_path, "a", encoding="utf-8") if log_path else None
    try:
        for packet in packet_iter:
            for match in engine.analyze_packet(packet):
                printer.print_alert(match, log_file)
    finally:
        if log_file:
            log_file.close()


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="mini-ids",
        description="Lightweight Snort-inspired intrusion detection rule engine "
        "(educational project, not production-grade).",
    )
    parser.add_argument("--rules", required=True, help="Path to the YAML rules file")
    parser.add_argument("--pcap", help="PCAP file to replay for offline analysis")
    parser.add_argument("--live", help="Network interface to capture on (requires root/admin)")
    parser.add_argument("--log", help="Optional path to append alerts as JSON Lines")
    args = parser.parse_args(argv)

    if not args.pcap and not args.live:
        parser.error("Specify either --pcap <file> or --live <interface>")
    if args.pcap and args.live:
        parser.error("Specify only one of --pcap or --live")

    mode = "--pcap" if args.pcap else "--live"
    source = args.pcap or args.live

    try:
        capture = PacketCapture(mode, source)
    except PacketCaptureError as exc:
        print(f"mini-ids: {exc}", file=sys.stderr)
        return 1

    try:
        print(
            f"mini-ids: loading rules from {args.rules} ...",
            file=sys.stderr,
        )
        _run(args.rules, args.log, capture)
    except RuleError as exc:
        print(f"mini-ids: invalid rules: {exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, PacketCaptureError) as exc:
        print(f"mini-ids: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        # Ctrl+C (e.g. stopping a live capture) exits with a message and
        # code 130. The sniff() thread is a daemon, so it dies with the
        # process automatically.
        print("\nMini-IDS stopped.", file=sys.stderr)
        return 130

    return 0


if __name__ == "__main__":
    sys.exit(main())
