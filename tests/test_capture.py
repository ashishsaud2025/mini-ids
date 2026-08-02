"""Deterministic tests for the capture abstraction.

pcap replay and live capture both eventually call ``scapy_to_packet_dict``,
so the core normalization logic is exercised directly with real Scapy
packets. The pcap/live iteration paths are tested with monkeypatched
``rdpcap``/``sniff`` so no capture file or raw-socket privileges are needed.
"""

import threading

import pytest

from src.capture import (
    PacketCapture,
    PacketCaptureError,
    _extract_payload,
    _find_l4,
    _l4_to_dict,
    scapy_to_packet_dict,
)

try:  # Scapy is installed, but keep the module importable even if absent.
    from scapy.all import Ether
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.packet import Raw
except Exception:  # pragma: no cover
    Ether = ICMP = IP = TCP = UDP = Raw = None


def tcp_pkt():
    return Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=80) / Raw(b"GET / HTTP/1.1")


def udp_pkt():
    return Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=54321, dport=53) / Raw(b"\x00\x01")


def icmp_pkt():
    return Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=8)


@pytest.mark.parametrize(
    "pkt,expected",
    [
        (tcp_pkt(), ("tcp", "10.0.0.1", "10.0.0.2", 12345, 80, b"GET / HTTP/1.1", 14)),
        (udp_pkt(), ("udp", "10.0.0.1", "10.0.0.2", 54321, 53, b"\x00\x01", 2)),
        # ICMP has no ports: src_port is None and dst_port is the ICMP type.
        (icmp_pkt(), ("icmp", "10.0.0.1", "10.0.0.2", None, 8, b"", 0)),
    ],
)
def test_scapy_to_packet_dict_normalizes_l4(pkt, expected):
    proto, src, dst, sport, dport, payload, plen = expected
    d = scapy_to_packet_dict(pkt, timestamp=123.0)
    assert d["timestamp"] == 123.0
    assert d["protocol"] == proto
    assert d["src"] == src
    assert d["dst"] == dst
    assert d["src_port"] == sport
    assert d["dst_port"] == dport
    assert d["payload"] == payload
    assert d["payload_len"] == plen
    assert d["raw"] == pkt.summary()


def test_scapy_to_packet_dict_uses_wall_clock_when_no_timestamp():
    d = scapy_to_packet_dict(tcp_pkt())
    assert isinstance(d["timestamp"], float)


def test_scapy_to_packet_dict_non_ip_packet():
    # An Ethernet-encapsulated raw payload without an IP layer
    # (unusual, but must not crash). Protocol falls back to the class name.
    pkt = Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66") / Raw(b"hello")
    d = scapy_to_packet_dict(pkt, timestamp=5.0)
    assert d["protocol"] == "ether"
    assert d["src"] == "aa:bb:cc:dd:ee:ff"
    assert d["dst"] == "11:22:33:44:55:66"
    assert d["src_port"] is None
    assert d["dst_port"] is None


def test_find_l4_and_extract_payload():
    pkt = tcp_pkt()
    l4 = _find_l4(pkt)
    assert isinstance(l4, TCP)
    assert _l4_to_dict(l4) == {"protocol": "tcp", "src_port": 12345, "dst_port": 80}
    payload, plen = _extract_payload(pkt)
    assert payload == b"GET / HTTP/1.1"
    assert plen == 14

    # Raw IP without any L4: payload is everything above IP.
    bare = IP(src="10.0.0.1", dst="10.0.0.2") / Raw(b"no transport here")
    assert _find_l4(bare) is None
    payload, plen = _extract_payload(bare)
    assert payload == b"no transport here"
    assert plen == 17


def test_packet_capture_unknown_mode():
    with pytest.raises(PacketCaptureError):
        PacketCapture("--bogus", "whatever")


def test_pcap_replay_iteration(monkeypatch):
    # Scapy 2.7 assigns built packets a wall-clock .time, so set explicit
    # timestamps to keep this test deterministic across Scapy versions.
    pkts = [tcp_pkt(), udp_pkt(), icmp_pkt()]
    for i, pkt in enumerate(pkts):
        pkt.time = 100.0 + i

    monkeypatch.setattr("src.capture.rdpcap", lambda path: pkts)
    capture = PacketCapture("--pcap", "fake.pcap")

    out = list(iter(capture))
    assert len(out) == 3
    assert out[0]["protocol"] == "tcp"
    assert out[1]["protocol"] == "udp"
    assert out[2]["protocol"] == "icmp"
    assert [p["timestamp"] for p in out] == [100.0, 101.0, 102.0]


def test_pcap_replay_uses_packet_timestamp(monkeypatch):
    pkts = [tcp_pkt()]
    pkts[0].time = 999.5
    monkeypatch.setattr("src.capture.rdpcap", lambda path: pkts)
    out = list(iter(PacketCapture("--pcap", "fake.pcap")))
    assert out[0]["timestamp"] == 999.5


def test_live_capture_streams_packets(monkeypatch):
    """The live path must yield normalized dicts via sniff(prn=)."""
    pkts = [tcp_pkt(), udp_pkt()]

    def fake_sniff(iface=None, prn=None, store=None):
        threading.Thread(target=_feed, args=(prn,), daemon=True).start()

    def _feed(prn):
        for pkt in pkts:
            prn(pkt)

    monkeypatch.setattr("src.capture.sniff", fake_sniff)

    captured = []
    for pkt in PacketCapture("--live", "eth0"):
        captured.append(pkt)
        if len(captured) == 2:
            break
    assert [p["protocol"] for p in captured] == ["tcp", "udp"]


def test_live_capture_requires_interface():
    with pytest.raises(PacketCaptureError, match="interface name"):
        list(iter(PacketCapture("--live", "")))


def test_live_capture_surfaces_sniff_errors(monkeypatch):
    """A sniff() exception must propagate as PacketCaptureError, not hang."""

    def boom(iface=None, prn=None, store=None):
        raise PermissionError("no raw sockets")

    monkeypatch.setattr("src.capture.sniff", boom)

    with pytest.raises(PacketCaptureError, match="Live capture failed"):
        list(iter(PacketCapture("--live", "eth0")))
