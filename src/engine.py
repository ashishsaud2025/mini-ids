"""Matching engine for mini-ids.

Two kinds of rules are supported:

Stateless rules: match a single packet by protocol, port, payload
  substring, payload regex, or packet-size condition.
Stateful rules: count events from a source IP inside a sliding time
  window (e.g. ``count > 10 in 5s from same src``).

Sliding windows use ``collections.deque`` per (rule, source IP) holding event
timestamps. Deque is chosen because appends and ``popleft()`` are O(1); events
expire from the oldest end, keeping the window bounded to events in the last
``T`` seconds. Stateful counters are keyed by ``(rule_name, src_ip)`` so
different rules and sources never share counters. Protocol/port filters are
applied before a packet is counted.

Window entries for sources that go idle are removed by a periodic cleanup
pass (see ``_cleanup_idle_windows``): without it, the ``(rule, src)`` dict
would retain one entry per source seen forever, and since source IPs are
attacker-controlled, that unbounded growth would itself be a DoS vector.
"""

import re
from collections import deque
from datetime import datetime

from src.rule_loader import COUNT_CONDITION_RE, SIZE_CONDITION_RE

# Sweep idle stateful windows every this many seconds of packet time. The
# window keys are (rule_name, src_ip) and src IPs are attacker-controlled,
# so without a sweep an ever-growing dict of dead windows would be a DoS
# vector in its own right. See _cleanup_idle_windows().
IDLE_CLEANUP_INTERVAL = 600.0


class Match:
    """A single rule match.

    ``trigger_packet`` is the packet that crossed the threshold for stateful
    rules, or the matched packet for stateless rules.
    """

    def __init__(self, rule, packet, detail):
        self.rule = rule
        self.packet = packet
        self.detail = detail
        self.timestamp = packet.get("timestamp")

    def to_alert(self):
        return {
            "timestamp": self.timestamp,
            "rule_name": self.rule["name"],
            "severity": self.rule["severity"],
            "protocol": self.packet.get("protocol"),
            "src": self.packet.get("src"),
            "src_port": self.packet.get("src_port"),
            "dst": self.packet.get("dst"),
            "dst_port": self.packet.get("dst_port"),
            "detail": self.detail,
        }


class IntrusionDetectionEngine:
    """Matches packets against a list of validated rules."""

    def __init__(self, rules):
        self.rules = rules
        # Key: (rule_name, src_ip) -> deque of event timestamps (ascending).
        self._windows = {}

        # Pre-compile regexes once. The loader already validated them, so
        # re.compile cannot fail here.
        self._regex_cache = {
            rule["name"]: re.compile(rule["payload_regex"]) for rule in rules if rule.get("payload_regex")
        }

        # Remember which stateful windows have already fired for the current
        # threshold crossing so a scan raising the count beyond the threshold
        # does not produce a new alert on every subsequent packet. The window
        # is reset when the count drops back to <= threshold.
        self._fired = set()

        # Packet-time of the last idle-window sweep, and the fixed window
        # size per rule (needed by the sweep to decide when a window is dead).
        self._last_cleanup = None
        self._window_seconds = {
            rule["name"]: int(COUNT_CONDITION_RE.match(rule["condition"]).group(2))
            for rule in rules
            if "condition" in rule and COUNT_CONDITION_RE.match(rule["condition"])
        }

    # Public API
    def analyze_packet(self, packet):
        """Return a list of Match objects for one packet.

        ``packet`` is a dict with at least: timestamp (datetime or epoch
        float), protocol ('tcp'/'udp'/'icmp'), src, dst. Optional: src_port,
        dst_port, payload (bytes or str), payload_len.
        """
        matches = []
        for rule in self.rules:
            match = self._match_rule(rule, packet)
            if match is not None:
                matches.append(match)
        return matches

    def analyze_packets(self, packets):
        """Analyze a sequence of packets, preserving order.

        Stateful windows are shared across the whole batch, so replaying a
        pcap produces the same results as streaming live packets with the
        same timestamps.
        """
        matches = []
        for packet in packets:
            matches.extend(self.analyze_packet(packet))
        return matches

    # Rule dispatch
    def _match_rule(self, rule, packet):
        # Protocol gate — every rule matches on protocol first.
        if rule["protocol"] != packet.get("protocol"):
            return None

        # Port gate (optional rule field).
        dst_port = rule.get("port")
        if dst_port is not None and packet.get("dst_port") != dst_port:
            return None

        has_condition = "condition" in rule
        has_contains = "payload_contains" in rule
        has_regex = "payload_regex" in rule

        # A rule may combine multiple stateless criteria (AND). If any
        # criterion fails, no match.
        if has_contains and not self._match_payload_contains(rule, packet):
            return None
        if has_regex and not self._match_payload_regex(rule, packet):
            return None
        if has_condition and SIZE_CONDITION_RE.match(rule["condition"]):
            return self._match_size_condition(rule, packet)

        # Stateful count conditions are applied after stateless filters.
        if has_condition and COUNT_CONDITION_RE.match(rule["condition"]):
            return self._update_stateful_window(rule, packet)

        # Pure stateless match (no condition, or contains/regex only).
        detail = {"matched": "stateless", "payload_len": packet.get("payload_len", 0)}
        return Match(rule, packet, detail)

    # Stateless helpers
    @staticmethod
    def _payload_bytes(packet):
        payload = packet.get("payload", b"")
        if isinstance(payload, str):
            return payload.encode("utf-8", errors="replace")
        return payload

    def _match_payload_contains(self, rule, packet):
        payload = self._payload_bytes(packet)
        for substring in rule["payload_contains"]:
            # Substrings are matched case-insensitively on the raw bytes so
            # that capitalized protocol keywords in captures still match.
            if substring.lower().encode() not in payload.lower():
                return False
        return True

    def _match_payload_regex(self, rule, packet):
        payload = self._payload_bytes(packet)
        try:
            text = payload.decode("utf-8", errors="replace")
        except Exception:
            return False
        return self._regex_cache[rule["name"]].search(text) is not None

    def _match_size_condition(self, rule, packet):
        threshold = int(SIZE_CONDITION_RE.match(rule["condition"]).group(1))
        if packet.get("payload_len", 0) <= threshold:
            return None
        detail = {
            "matched": "payload_len",
            "payload_len": packet.get("payload_len", 0),
            "threshold": threshold,
        }
        return Match(rule, packet, detail)

    # Stateful sliding-window logic
    def _event_timestamp(self, packet):
        """Return the event timestamp as a float (epoch seconds)."""
        ts = packet.get("timestamp")
        if isinstance(ts, datetime):
            return ts.timestamp()
        return float(ts)

    def _update_stateful_window(self, rule, packet):
        """Insert the event into the rule's window and evict expired entries.

        Returns a Match if the window just crossed the threshold (i.e. the
        rule fires for this packet), None otherwise.
        """
        match = COUNT_CONDITION_RE.match(rule["condition"])
        threshold = int(match.group(1))
        window_seconds = int(match.group(2))

        src = packet["src"]
        if src is None:
            return None  # cannot count events without a source

        key = (rule["name"], src)
        now = self._event_timestamp(packet)

        # Sweep dead windows periodically. Triggered on every stateful packet
        # (fire or not) so a long-lived scan cannot starve the cleanup; the
        # check itself is O(1). Traffic that fully stops cannot grow memory,
        # so there is nothing to reclaim in that case.
        if self._last_cleanup is None or now - self._last_cleanup >= IDLE_CLEANUP_INTERVAL:
            self._last_cleanup = now
            self._cleanup_idle_windows(now)

        window = self._windows.get(key)
        if window is None:
            window = deque()
            self._windows[key] = window

        window.append(now)

        # Evict events older than the window. Because the deque is always
        # sorted in ascending order (we append monotonically increasing
        # timestamps), expired events are always at the left end, so popleft
        # is the correct O(1) eviction.
        cutoff = now - window_seconds
        while window and window[0] < cutoff:
            window.popleft()

        # Fire only on the exact transition <= threshold -> > threshold.
        # This gives one alert per threshold crossing, not one per packet.
        crossed = len(window) > threshold
        if crossed and key not in self._fired:
            self._fired.add(key)
            detail = {
                "matched": "stateful_count",
                "events_in_window": len(window),
                "threshold": threshold,
                "window_seconds": window_seconds,
                "src": src,
            }
            return Match(rule, packet, detail)
        if not crossed:
            self._fired.discard(key)

        return None

    def _cleanup_idle_windows(self, now):
        """Drop window dict entries whose events have all expired.

        A window's newest event sits at the back of the deque. If even that
        event is older than the rule's own window (now - window_seconds),
        every event is expired, the window can never cross a threshold again,
        and keeping it would waste memory for the lifetime of the process.
        """
        for key, window in list(self._windows.items()):
            rule_name, _src = key
            window_seconds = self._window_seconds.get(rule_name, 0)
            if window and window[-1] < now - window_seconds:
                del self._windows[key]
                self._fired.discard(key)
