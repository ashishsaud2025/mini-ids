"""Generate a small test pcap for mini-ids demo/verification purposes."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scapy.all import IP, TCP, UDP, Raw, wrpcap  # noqa: E402


def main():
    out = Path(__file__).resolve().parents[1] / "test_traffic.pcap"
    packets = []

    # FTP login (stateless payload match). The rule needs both "USER" and
    # "PASS" in a single packet payload — segmenting would require TCP
    # reassembly (documented limitation), so this uses one client segment
    # carrying both commands, which real FTP clients can do.
    packets.append(IP(src="10.0.0.5", dst="192.168.1.10") / TCP(sport=50000, dport=21, flags="S"))
    packets.append(IP(src="192.168.1.10", dst="10.0.0.5") / TCP(sport=21, dport=50000, flags="SA"))
    packets.append(
        IP(src="10.0.0.5", dst="192.168.1.10")
        / TCP(sport=50000, dport=21, flags="PA")
        / Raw(b"USER alice\r\nPASS hunter2\r\n")
    )

    # Suspicious User-Agent on HTTP port 80
    packets.append(
        IP(src="10.0.0.6", dst="93.184.216.34")
        / TCP(sport=51000, dport=80, flags="PA")
        / Raw(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\n\r\n")
    )

    # Large DNS response (512-byte payload on UDP 53). The simplified engine
    # matches `port` against the destination port only (see README), so this
    # packet is modelled from the resolver side with dport=53 to trigger the
    # Unusually Large DNS Response rule.
    packets.append(IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=53000, dport=53) / Raw(b"x" * 600))

    # Port-scan burst: 110 SYN packets from one source to many destinations
    # ports within a few seconds -> stateful TCP Port Scan rule
    for i in range(110):
        packets.append(
            IP(src="203.0.113.9", dst="192.168.1.1") / TCP(sport=40000 + i, dport=1000 + i % 200, flags="S")
        )

    wrpcap(str(out), packets)
    print(f"Wrote {len(packets)} packets to {out}")


if __name__ == "__main__":
    main()
