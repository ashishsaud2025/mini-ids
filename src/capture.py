"""Packet input abstraction for mini-ids.

Provides two sources of packets, both yielding the same normalized dict
format so the engine never cares where a packet came from:

    {
        "timestamp":  eg: 2026-07-31T15:43:07.543,          # replay: pcap ts, live: sniff time
        "protocol":   "tcp" | "udp" | "icmp" | ...,
        "src":        source IP string,
        "src_port":   source port (TCP/UDP only),
        "dst":        destination IP string,
        "dst_port":   destination port (TCP/UDP only),
        "payload":    bytes (raw application payload, decoded below L4),
        "payload_len": int,
        "raw":        scapy packet summary string (debug aid),
    }

Live capture uses scapy's ``sniff()`` with ``prn=`` so packets are processed
as they arrive (streaming) instead of buffering the whole capture in memory.
Replay mode uses ``rdpcap()`` then iterates packets — pcaps are usually small
enough to hold in memory for this educational tool.

Live capture requires root/admin privileges. On Linux/macOS the tool must be
run with ``sudo``; on Windows the underlying Npcap driver must be installed
and the process must run elevated. See README.md for details.
"""

import threading
import time
from queue import Queue

from scapy.all import rdpcap, sniff
from scapy.layers.inet import ICMP, IP, TCP, UDP

SUPPORTED_TRANSPORTS = {TCP, UDP, ICMP}


class PacketCaptureError(Exception):
    pass


def _find_l4(pkt):
    """Return the first TCP/UDP/ICMP layer, or None if absent.

    Scapy's ``getlayer`` does not accept a tuple of layer classes on all
    versions (notably 2.7.x), so we probe each transport individually. This
    also avoids accidentally falling back to the IP layer when no L4 exists.
    """
    for cls in (TCP, UDP, ICMP):
        layer = pkt.getlayer(cls)
        if layer is not None:
            return layer
    return None


def _l4_to_dict(l4):
    """Extract a normalized dict from a Scapy L4 layer (or lower layers)."""
    # ICMP has no ports; use the ICMP type as the "port" for rule matching.
    if isinstance(l4, ICMP):
        return {"protocol": "icmp", "src_port": None, "dst_port": l4.type}

    if isinstance(l4, TCP):
        return {"protocol": "tcp", "src_port": l4.sport, "dst_port": l4.dport}

    if isinstance(l4, UDP):
        return {"protocol": "udp", "src_port": l4.sport, "dst_port": l4.dport}

    # Unknown/generic layer,  report by layer name so rules can at least
    # match on a string protocol.
    return {"protocol": l4.__class__.__name__.lower(), "src_port": None, "dst_port": None}


def _extract_payload(pkt):
    """Return (payload_bytes, payload_len) for the portion above L4."""
    l4 = _find_l4(pkt)
    if l4 is None:
        # No transport layer (e.g. raw IP),  payload is everything above IP.
        upper = pkt.getlayer(IP).payload if pkt.haslayer(IP) else None
        if upper is None:
            return b"", 0
        return bytes(upper), len(upper)
    return bytes(l4.payload), len(l4.payload)


def scapy_to_packet_dict(pkt, timestamp=None):
    """Convert a Scapy packet to the engine's normalized dict."""
    if timestamp is None:
        timestamp = time.time()
    else:
        timestamp = float(timestamp)

    if pkt.haslayer(IP):
        ip = pkt[IP]
        src, dst = ip.src, ip.dst
        # Prefer transport info; fall back to IP proto number as string.
        l4 = _find_l4(pkt) or ip
        info = _l4_to_dict(l4)
        if "protocol" not in info:
            info["protocol"] = str(ip.proto)
    else:
        src = getattr(pkt, "src", None)
        dst = getattr(pkt, "dst", None)
        info = {"protocol": pkt.__class__.__name__.lower(), "src_port": None, "dst_port": None}

    payload, payload_len = _extract_payload(pkt)

    return {
        "timestamp": timestamp,
        "protocol": info.get("protocol", "unknown"),
        "src": src,
        "src_port": info.get("src_port"),
        "dst": dst,
        "dst_port": info.get("dst_port"),
        "payload": payload,
        "payload_len": payload_len,
        "raw": pkt.summary(),
    }


class PacketCapture:
    """Yields normalized packet dicts from a pcap file or a live interface.

    Usage::

        for packet in PacketCapture("--pcap", "capture.pcap"):
            ...
        for packet in PacketCapture("--live", "eth0"):
            ...
    """

    def __init__(self, mode, source):
        if mode not in ("--pcap", "--live"):
            raise PacketCaptureError(f"Unknown capture mode {mode!r}; use --pcap or --live")
        self.mode = mode
        self.source = source

    def __iter__(self):
        if self.mode == "--pcap":
            return self._iter_pcap()
        return self._iter_live()

    # Pcap replay
    def _iter_pcap(self):
        packets = rdpcap(self.source)  # raises Scapy_Exception if missing/invalid
        for pkt in packets:
            ts = float(getattr(pkt, "time", 0.0) or 0.0)
            yield scapy_to_packet_dict(pkt, timestamp=ts)

    # Live capture (requires root/admin — documented in README)
    def _iter_live(self):
        # Pre-validate the interface is non-empty; sniff() itself will
        # raise if the interface does not exist or we lack privileges.
        if not self.source:
            raise PacketCaptureError("Live capture requires an interface name, e.g. --live eth0")

        # Streaming generator: sniff() uses prn= to push each packet through
        # a queue that this generator yields from. This avoids buffering the
        # whole capture in memory (store=0) unlike a naive store=True +
        # iterate approach.
        #
        # Errors raised inside the sniff thread (permission denied, unknown
        # interface, missing Npcap, ...) are captured and re-raised here so
        # the main generator does not block forever on an empty queue.
        queue = Queue()
        error_box = []

        def _handler(pkt):
            queue.put(pkt)

        def _run():
            try:
                sniff(iface=self.source, prn=_handler, store=0)
            except Exception as exc:  # noqa: BLE001 — surface any sniff failure
                error_box.append(exc)
                queue.put(None)  # sentinel to unblock the generator

        # No timeout: run until Ctrl+C terminates the process. store=0 keeps
        # scapy from retaining every packet in its internal list.
        sniffer = threading.Thread(target=_run, daemon=True)
        sniffer.start()

        while True:
            pkt = queue.get()
            if pkt is None:
                if error_box:
                    raise PacketCaptureError(f"Live capture failed: {error_box[0]}") from error_box[0]
                return
            yield scapy_to_packet_dict(pkt)
