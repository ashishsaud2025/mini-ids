"""Locate packets containing interesting strings and report their flows.

Helps users see exactly which src/dst/port flows carry plaintext
credentials or HTTP headers so they can author targeted rules.
"""

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.capture import PacketCapture


def main(path):
    capture = PacketCapture("--pcap", path)

    flow_hits = Counter()
    flows = {}

    NEEDLES = [
        ("USER", b"USER"),
        ("PASS", b"PASS"),
        ("login:", b"login:"),
        ("Password:", b"Password:"),
        ("Authorization: Basic", b"Authorization: Basic"),
        ("HTTP/1.", b"HTTP/1."),
        ("User-Agent:", b"User-Agent:"),
        ("curl", b"curl"),
        ("python-requests", b"python-requests"),
        ("Wget", b"Wget"),
    ]

    for pkt in capture:
        payload = pkt["payload"]
        if not payload:
            continue
        low = payload.lower()
        for label, needle in NEEDLES:
            if needle.lower() in low:
                flow = f"{pkt['src']}:{pkt['src_port']} -> {pkt['dst']}:{pkt['dst_port']} ({pkt['protocol']})"
                flow_hits[(label, flow)] += 1
                flows.setdefault(flow, []).append(label)

    print(f"Flows containing interesting strings in {path}:\n")
    for flow, labels in sorted(flows.items()):
        hits = ", ".join(f"{label}=x{flow_hits[(label, flow)]}" for label in sorted(set(labels)))
        print(f"  {flow}  [{hits}]")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python scripts/find_interesting.py <file.pcapng>")
        raise SystemExit(1)
    main(sys.argv[1])
