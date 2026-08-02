"""Deterministic engine tests.

All tests use fake timestamped events (epoch floats) rather than real
captures, so they run instantly and are fully reproducible. No Scapy
dependency is required to run this file.
"""

from src.engine import IntrusionDetectionEngine


# Helpers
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


# Stateless matching
def test_stateless_payload_contains_match():
    rules = [
        {
            "name": "FTP",
            "protocol": "tcp",
            "port": 21,
            "payload_contains": ["USER", "PASS"],
            "severity": "high",
        }
    ]
    engine = IntrusionDetectionEngine(rules)
    pkt = packet(100.0, src_port=12345, dst_port=21, payload=b"USER anonymous\r\nPASS x\r\n")

    matches = engine.analyze_packet(pkt)

    assert len(matches) == 1
    alert = matches[0].to_alert()
    assert alert["rule_name"] == "FTP"
    assert alert["severity"] == "high"
    assert alert["src"] == "1.1.1.1"
    assert alert["dst"] == "2.2.2.2"
    assert alert["src_port"] == 12345
    assert alert["dst_port"] == 21
    assert alert["detail"]["matched"] == "stateless"


def test_stateless_payload_contains_case_insensitive():
    rules = [
        {
            "name": "FTP",
            "protocol": "tcp",
            "port": 21,
            "payload_contains": ["user", "pass"],
            "severity": "high",
        }
    ]
    engine = IntrusionDetectionEngine(rules)
    pkt = packet(100.0, dst_port=21, payload=b"USER anonymous\r\nPass x\r\n")
    assert len(engine.analyze_packet(pkt)) == 1


def test_stateless_payload_contains_no_match_when_missing_substring():
    rules = [
        {
            "name": "FTP",
            "protocol": "tcp",
            "port": 21,
            "payload_contains": ["USER", "PASS"],
            "severity": "high",
        }
    ]
    engine = IntrusionDetectionEngine(rules)
    pkt = packet(100.0, dst_port=21, payload=b"USER anonymous only")
    assert engine.analyze_packet(pkt) == []


def test_stateless_wrong_port_no_match():
    rules = [
        {
            "name": "FTP",
            "protocol": "tcp",
            "port": 21,
            "payload_contains": ["USER"],
            "severity": "high",
        }
    ]
    engine = IntrusionDetectionEngine(rules)
    pkt = packet(100.0, dst_port=22, payload=b"USER x")
    assert engine.analyze_packet(pkt) == []


def test_stateless_regex_match():
    rules = [
        {
            "name": "BadUA",
            "protocol": "tcp",
            "port": 80,
            "payload_regex": "curl|python-requests|Wget",
            "severity": "low",
        }
    ]
    engine = IntrusionDetectionEngine(rules)
    pkt = packet(100.0, dst_port=80, payload=b"User-Agent: curl/8.0")
    assert len(engine.analyze_packet(pkt)) == 1


def test_stateless_regex_no_match():
    rules = [
        {
            "name": "BadUA",
            "protocol": "tcp",
            "port": 80,
            "payload_regex": "curl|python-requests|Wget",
            "severity": "low",
        }
    ]
    engine = IntrusionDetectionEngine(rules)
    pkt = packet(100.0, dst_port=80, payload=b"User-Agent: Mozilla/5.0")
    assert engine.analyze_packet(pkt) == []


def test_protocol_mismatch_no_match():
    rules = [
        {
            "name": "FTP",
            "protocol": "tcp",
            "port": 21,
            "payload_contains": ["USER"],
            "severity": "high",
        }
    ]
    engine = IntrusionDetectionEngine(rules)
    pkt = packet(100.0, protocol="udp", dst_port=21, payload=b"USER x")
    assert engine.analyze_packet(pkt) == []


def test_size_condition_match_and_no_match():
    rules = [
        {
            "name": "BigDNS",
            "protocol": "udp",
            "port": 53,
            "condition": "payload_len > 512",
            "severity": "high",
        }
    ]
    engine = IntrusionDetectionEngine(rules)

    small = packet(100.0, protocol="udp", dst_port=53, payload_len=100, payload=b"x" * 100)
    assert engine.analyze_packet(small) == []

    big = packet(100.0, protocol="udp", dst_port=53, payload_len=600, payload=b"x" * 600)
    matches = engine.analyze_packet(big)
    assert len(matches) == 1
    assert matches[0].detail["matched"] == "payload_len"
    assert matches[0].detail["payload_len"] == 600


def test_combined_contains_and_regex_match():
    rules = [
        {
            "name": "HTTPBasic",
            "protocol": "tcp",
            "port": 80,
            "payload_contains": ["Authorization"],
            "payload_regex": "Basic [A-Za-z0-9+/=]+",
            "severity": "high",
        }
    ]
    engine = IntrusionDetectionEngine(rules)
    pkt = packet(100.0, dst_port=80, payload=b"Authorization: Basic dXNlcjpwYXNz")
    assert len(engine.analyze_packet(pkt)) == 1


# Stateful sliding-window counting (uses fake epoch timestamps)
def test_stateful_fires_at_threshold_crossing():
    rules = [
        {
            "name": "PortScan",
            "protocol": "tcp",
            "condition": "count > 3 in 10s from same src",
            "severity": "medium",
        }
    ]
    engine = IntrusionDetectionEngine(rules)

    # 3 packets → count == threshold → no alert yet (needs > 3)
    for ts in (100.0, 101.0, 102.0):
        assert engine.analyze_packet(packet(ts)) == []

    # 4th packet → count == 4 > 3 → fires exactly once
    matches = engine.analyze_packet(packet(103.0))
    assert len(matches) == 1
    alert = matches[0].to_alert()
    assert alert["rule_name"] == "PortScan"
    assert alert["severity"] == "medium"
    assert alert["detail"]["events_in_window"] == 4
    assert alert["detail"]["threshold"] == 3
    assert alert["detail"]["window_seconds"] == 10

    # Further packets with count still > 3 must NOT re-fire
    # (one alert per threshold crossing, not per packet)
    for ts in (104.0, 105.0):
        assert engine.analyze_packet(packet(ts)) == []


def test_stateful_window_recovers_and_refires_after_eviction():
    rules = [
        {
            "name": "PortScan",
            "protocol": "tcp",
            "condition": "count > 3 in 10s from same src",
            "severity": "medium",
        }
    ]
    engine = IntrusionDetectionEngine(rules)

    # Cross the threshold at t=103 (count=4)
    for ts in (100.0, 101.0, 102.0):
        engine.analyze_packet(packet(ts))
    assert len(engine.analyze_packet(packet(103.0))) == 1

    # Gap of 11s: all 4 events age out and the window drops to count=1
    assert engine.analyze_packet(packet(114.0)) == []  # count=1, under threshold

    # Push above 3 again: t=115 → count=2, t=116 → count=3 (both still
    # <= threshold, no fire); t=117 → count=4 → refires.
    for ts in (115.0, 116.0):
        assert engine.analyze_packet(packet(ts)) == []
    matches = engine.analyze_packet(packet(117.0))
    assert len(matches) == 1
    assert matches[0].detail["events_in_window"] == 4


def test_stateful_sources_are_isolated():
    rules = [
        {
            "name": "PortScan",
            "protocol": "tcp",
            "condition": "count > 3 in 10s from same src",
            "severity": "medium",
        }
    ]
    engine = IntrusionDetectionEngine(rules)

    for ts in (100.0, 101.0, 102.0):
        engine.analyze_packet(packet(ts, src="1.1.1.1"))
        engine.analyze_packet(packet(ts, src="2.2.2.2"))

    # Both sources at count=3 → neither has fired yet
    assert engine.analyze_packet(packet(103.0, src="1.1.1.1")) != []
    assert engine.analyze_packet(packet(104.0, src="2.2.2.2")) != []


def test_stateful_window_does_not_share_state_between_rules():
    rules = [
        {
            "name": "RuleA",
            "protocol": "tcp",
            "condition": "count > 2 in 10s from same src",
            "severity": "low",
        },
        {
            "name": "RuleB",
            "protocol": "tcp",
            "condition": "count > 5 in 10s from same src",
            "severity": "high",
        },
    ]
    engine = IntrusionDetectionEngine(rules)

    # Three packets: RuleA crosses 2 at t=102 (count=3); RuleB stays at
    # count=3 (below 5) so it must never fire.
    for ts in (100.0, 101.0):
        assert engine.analyze_packet(packet(ts)) == []  # RuleA counts 1,2

    matches = engine.analyze_packet(packet(102.0))  # RuleA count=3 → fires
    assert len(matches) == 1
    assert matches[0].rule["name"] == "RuleA"
    assert matches[0].detail["events_in_window"] == 3
    assert ("RuleB", "1.1.1.1") not in engine._fired


def test_stateful_condition_with_port_filter_only_counts_matching_packets():
    rules = [
        {
            "name": "SSHBrute",
            "protocol": "tcp",
            "port": 22,
            "condition": "count > 2 in 10s from same src",
            "severity": "high",
        }
    ]
    engine = IntrusionDetectionEngine(rules)

    for ts in (100.0, 101.0, 102.0):
        # non-SSH packets must not count
        assert engine.analyze_packet(packet(ts, dst_port=80)) == []

    # First SSH packet → count=1
    assert engine.analyze_packet(packet(103.0, dst_port=22)) == []

    # Second SSH packet → count=2
    assert engine.analyze_packet(packet(104.0, dst_port=22)) == []

    # Third SSH packet → count=3 > 2 → fires
    matches = engine.analyze_packet(packet(105.0, dst_port=22))
    assert len(matches) == 1
    assert matches[0].detail["events_in_window"] == 3


def test_stateful_timestamps_use_packet_time_not_wall_clock():
    """A burst in the past must be detected using packet timestamps."""
    rules = [
        {
            "name": "Burst",
            "protocol": "icmp",
            "condition": "count > 2 in 1s from same src",
            "severity": "medium",
        }
    ]
    engine = IntrusionDetectionEngine(rules)

    # Five pings within a single second - all should count even though the
    # test process wall clock is far ahead of these epochs.
    for i in range(5):
        matches = engine.analyze_packet(packet(2000.0 + i * 0.1, protocol="icmp"))
        if i < 2:
            assert matches == []  # counts 1, 2 - still at/below threshold
        else:
            # i=2 → count=3 > 2 fires; i=3,4 stay above threshold so
            # the window must NOT re-fire (one alert per crossing).
            assert len(matches) == (1 if i == 2 else 0)
            if matches:
                assert matches[0].detail["events_in_window"] == i + 1


# Idle-window cleanup (bounded memory for (rule, src) dict)
def test_stateful_idle_windows_are_cleaned_up_and_fired_markers_dropped():
    rules = [
        {
            "name": "PortScan",
            "protocol": "tcp",
            "condition": "count > 3 in 10s from same src",
            "severity": "medium",
        }
    ]
    engine = IntrusionDetectionEngine(rules)

    # src1 crosses the threshold (fires); src2 gets a window but stays below.
    for ts in (100.0, 101.0, 102.0, 103.0):
        engine.analyze_packet(packet(ts, src="1.1.1.1"))
    engine.analyze_packet(packet(104.0, src="2.2.2.2"))

    assert ("PortScan", "1.1.1.1") in engine._windows
    assert ("PortScan", "2.2.2.2") in engine._windows
    assert ("PortScan", "1.1.1.1") in engine._fired

    # Jump more than IDLE_CLEANUP_INTERVAL (600s) later: every event in both
    # windows is now older than the 10s rule window, so the sweep must drop
    # both entries and their fired markers. The sweep packet itself creates a
    # fresh window for its own src afterwards.
    engine.analyze_packet(packet(1700.0, src="9.9.9.9"))

    assert ("PortScan", "1.1.1.1") not in engine._windows
    assert ("PortScan", "2.2.2.2") not in engine._windows
    assert ("PortScan", "9.9.9.9") in engine._windows
    assert len(engine._fired) == 0


def test_stateful_active_window_survives_cleanup():
    rules = [
        {
            "name": "PortScan",
            "protocol": "tcp",
            "condition": "count > 3 in 10s from same src",
            "severity": "medium",
        }
    ]
    engine = IntrusionDetectionEngine(rules)

    # src1 goes idle early; src2 keeps sending up to the sweep point.
    for ts in (100.0, 101.0, 102.0):
        engine.analyze_packet(packet(ts, src="1.1.1.1"))
    engine.analyze_packet(packet(1695.0, src="2.2.2.2"))  # triggers the sweep

    assert ("PortScan", "1.1.1.1") not in engine._windows
    assert ("PortScan", "2.2.2.2") in engine._windows  # newest event is fresh

    engine.analyze_packet(packet(1700.0, src="2.2.2.2"))
    assert ("PortScan", "2.2.2.2") in engine._windows


# analyze_packets batch API
def test_analyze_packets_preserves_order_and_fires_once():
    rules = [
        {
            "name": "PortScan",
            "protocol": "tcp",
            "condition": "count > 3 in 10s from same src",
            "severity": "medium",
        }
    ]
    engine = IntrusionDetectionEngine(rules)

    packets = [packet(100.0 + i) for i in range(8)]
    matches = engine.analyze_packets(packets)

    # Only one alert: at the 4th packet (count crosses 3).
    assert len(matches) == 1
    assert matches[0].packet["timestamp"] == 103.0
