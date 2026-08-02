"""Summarize a pcap/pcapng file for rule authoring.

Prints a protocol histogram, top ports, and sniffs payload contents for
common interesting strings so the user can see what mini-ids would match.
"""

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.capture import PacketCapture


def main(path):
    capture = PacketCapture("--pcap", path)
    proto_counts = Counter()
    dport_counts = Counter()
    sport_counts = Counter()
    total = 0
    interesting = Counter()

    # Strings mini-ids rules typically look for
    NEEDLES = [
        b"USER",
        b"PASS",
        b"login:",
        b"Password:",
        b"Authorization: Basic",
        b"curl",
        b"python-requests",
        b"Wget",
        b"wget",
        b"GET ",
        b"POST ",
        b"HTTP/1.",
        b"Host:",
        b"User-Agent:",
    ]

    for pkt in capture:
        total += 1
        proto_counts[pkt["protocol"]] += 1
        if pkt["dst_port"] is not None:
            dport_counts[pkt["dst_port"]] += 1
        if pkt["src_port"] is not None:
            sport_counts[pkt["src_port"]] += 1

        payload = pkt["payload"]
        if payload:
            for needle in NEEDLES:
                if needle.lower() in payload.lower():
                    interesting[needle.decode()] += 1

    print(f"file      : {path}")
    print(f"packets   : {total}")
    print(f"\nprotocols : {dict(proto_counts.most_common())}")
    print(f"\ntop dst ports : {dict(dport_counts.most_common(15))}")
    print(f"\ntop src ports : {dict(sport_counts.most_common(10))}")
    print("\ninteresting payload strings:")
    if interesting:
        for needle, count in interesting.most_common():
            print(f"  {needle!r}: {count}")
    else:
        print("  (none found)")

    # Show a few sample payloads
    print("\nsample payloads (first 5 with data):")
    shown = 0
    capture = PacketCapture("--pcap", path)
    for pkt in capture:
        if pkt["payload"] and shown < 5:
            print(
                f"  [{pkt['protocol']} {pkt['src']}:{pkt['src_port']} -> "
                f"{pkt['dst']}:{pkt['dst_port']}] {pkt['payload'][:80]!r}"
            )
            shown += 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python scripts/analyze_pcap.py <file.pcapng>")
        raise SystemExit(1)
    main(sys.argv[1])
