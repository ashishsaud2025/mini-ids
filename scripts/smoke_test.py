"""End-to-end smoke test for mini-ids.

Replays fake packet dicts through the engine + alert printer without needing
a real pcap or Scapy, proving the pipeline (loader → engine → JSONL) works.
"""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.engine import IntrusionDetectionEngine
from src.rule_loader import RuleLoader


def main():
    rules_path = Path(__file__).resolve().parents[1] / "rules.yaml"

    # 1. Load + validate the shipped rules
    rules = RuleLoader(str(rules_path)).load_rules()
    print(f"[smoke] loaded {len(rules)} rules from {rules_path.name}")

    # 2. Stream fake packets through engine
    engine = IntrusionDetectionEngine(rules)

    packets = []
    # FTP login (stateless)
    packets.append(
        {
            "timestamp": 1000.0,
            "protocol": "tcp",
            "src": "10.0.0.5",
            "src_port": 50000,
            "dst": "192.168.1.10",
            "dst_port": 21,
            "payload": b"USER alice\r\nPASS hunter2\r\n",
            "payload_len": 28,
        }
    )
    # Suspicious User-Agent on port 80 (stateless regex)
    packets.append(
        {
            "timestamp": 1000.2,
            "protocol": "tcp",
            "src": "10.0.0.5",
            "src_port": 50001,
            "dst": "192.168.1.10",
            "dst_port": 80,
            "payload": b"GET / HTTP/1.1\r\nUser-Agent: curl/8.0\r\n",
            "payload_len": 43,
        }
    )
    # Large DNS response (size condition). The rule's `port: 53` matches the
    # destination port, so this is modelled as a large UDP payload on dst 53.
    packets.append(
        {
            "timestamp": 1000.4,
            "protocol": "udp",
            "src": "10.0.0.5",
            "src_port": 50000,
            "dst": "8.8.8.8",
            "dst_port": 53,
            "payload": b"x" * 600,
            "payload_len": 600,
        }
    )
    # Port-scan burst: 120 TCP packets from same src in 3s → stateful
    for i in range(120):
        packets.append(
            {
                "timestamp": 2000.0 + i * 0.025,
                "protocol": "tcp",
                "src": "203.0.113.9",
                "src_port": 40000 + i,
                "dst": "192.168.1.1",
                "dst_port": 1000 + i % 200,
                "payload": b"",
                "payload_len": 0,
            }
        )

    matches = engine.analyze_packets(packets)
    print(f"[smoke] produced {len(matches)} alert(s)")

    # 3. Serialize to JSONL exactly like cli.py does
    with tempfile.NamedTemporaryFile("w+", suffix=".jsonl", delete=False) as fh:
        jsonl_path = fh.name
        for m in matches:
            alert = m.to_alert()
            try:
                alert["timestamp"] = alert["timestamp"].isoformat(timespec="milliseconds")
            except AttributeError:
                pass
            fh.write(json.dumps(alert) + "\n")

    with open(jsonl_path, encoding="utf-8") as fh:
        lines = fh.readlines()
    print(f"[smoke] wrote {len(lines)} JSONL line(s) to {jsonl_path}")

    # 4. Assert expected alerts exist
    names = {json.loads(line)["rule_name"] for line in lines}
    expected = {
        "Plaintext FTP Login",
        "Suspicious User-Agent",
        "Unusually Large DNS Response",
        "TCP Port Scan",
    }
    missing = expected - names
    if missing:
        print(f"[smoke] FAIL: missing expected alerts {sorted(missing)} (got {sorted(names)})")
        return 1

    print("[smoke] OK: all expected alerts present")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
