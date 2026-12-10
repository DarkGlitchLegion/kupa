"""Bounded in-memory traffic counters."""
from collections import Counter, defaultdict, deque
from time import time


class TrafficAnalyzer:
    def __init__(self, window_seconds=60, max_events=50000):
        self.window_seconds, self.max_events = window_seconds, max_events
        self.total_packets = 0
        self.protocols = Counter()
        self.events = deque(maxlen=max_events)
        self.connections = Counter()
        self.ports = defaultdict(set)
        self.destinations = defaultdict(set)
        self.syn_counts = Counter()

    def update(self, packet):
        now = time()
        self.total_packets += 1
        protocol, src, dst = packet.get("protocol", "OTHER"), packet.get("src_ip"), packet.get("dst_ip")
        self.protocols[protocol] += 1
        self.events.append((now, src, dst, protocol, packet.get("dst_port"), packet.get("tcp_flags", "")))
        if src:
            self.connections[src] += 1
            if packet.get("dst_port") is not None: self.ports[src].add(packet["dst_port"])
            if dst: self.destinations[src].add(dst)
            if protocol == "TCP" and "S" in packet.get("tcp_flags", "") and "A" not in packet.get("tcp_flags", ""):
                self.syn_counts[src] += 1
        cutoff = now - self.window_seconds
        while self.events and self.events[0][0] < cutoff: self.events.popleft()
        active = {event[1] for event in self.events if event[1]}
        self.ports = defaultdict(set, {key: value for key, value in self.ports.items() if key in active})
        self.destinations = defaultdict(set, {key: value for key, value in self.destinations.items() if key in active})
        self.syn_counts = Counter({key: value for key, value in self.syn_counts.items() if key in active})

    def stats(self):
        return {"total_packets": self.total_packets, "protocols": dict(self.protocols),
                "connections_per_source": dict(self.connections), "active_events": len(self.events)}
