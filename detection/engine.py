"""Threshold and behavior based detection over packet summaries."""
from collections import OrderedDict, defaultdict, deque
from time import time
from ipaddress import ip_address
from config import ALERT_COOLDOWN, SUSPICIOUS_PORTS, THRESHOLDS, WINDOW_SECONDS
from .rules import default_rules
from .signatures import suspicious_port


class DetectionEngine:
    def __init__(self, alert_manager=None, thresholds=None, window_seconds=WINDOW_SECONDS, cooldown=ALERT_COOLDOWN):
        self.alert_manager = alert_manager
        self.thresholds = {**THRESHOLDS, **(thresholds or {})}
        self.window = window_seconds
        self.cooldown = cooldown
        self.rules = default_rules(self.thresholds)
        self.max_sources = 2048
        self.events = OrderedDict()
        self.last_alert = {}

    def set_enabled(self, rule_id, enabled):
        if rule_id not in self.rules: raise ValueError(f"Unknown rule: {rule_id}")
        self.rules[rule_id].enabled = enabled

    def process(self, packet):
        src, dst = packet.get("src_ip"), packet.get("dst_ip")
        if not src: return []
        try: src = str(ip_address(src))
        except ValueError: return []
        dst_port = packet.get("dst_port")
        now = time()
        events = self.events.setdefault(src, deque())
        self.events.move_to_end(src)
        events.append((now, packet))
        while events and events[0][0] < now - self.window: events.popleft()
        if not events:
            self.events.pop(src, None)
            return []
        while len(self.events) > self.max_sources:
            expired_src, _ = self.events.popitem(last=False)
            self.last_alert = {key: stamp for key, stamp in self.last_alert.items() if key[1] != expired_src}
        packets = [event[1] for event in events]
        counts = defaultdict(int)
        ports, destinations, services = set(), set(), set()
        for item in packets:
            counts[item.get("protocol")] += 1
            if item.get("dst_port") is not None: ports.add(item["dst_port"]); services.add((item.get("protocol"), item["dst_port"]))
            if item.get("dst_ip"): destinations.add(item["dst_ip"])
        syns = sum(1 for item in packets if item.get("protocol") == "TCP" and "S" in item.get("tcp_flags", "") and "A" not in item.get("tcp_flags", ""))
        candidates = []
        def add(rid, evidence, dest=None, severity=None):
            rule = self.rules[rid]
            if rule.enabled: candidates.append((rid, evidence, dest, severity or rule.severity))
        if len(ports) >= self.thresholds["PORT_SCAN_PORTS"]: add("PORT_SCAN", f"{len(ports)} destination ports in {self.window}s")
        if syns >= self.thresholds["SYN_SCAN_SYN"] and syns / max(counts["TCP"], 1) >= self.thresholds["SYN_SCAN_RATIO"]: add("SYN_SCAN", f"{syns} SYNs; {syns}/{counts['TCP']} TCP packets had SYN without ACK")
        if counts["ICMP"] >= self.thresholds["ICMP_FLOOD_PPS"]: add("ICMP_FLOOD", f"{counts['ICMP']} ICMP packets in {self.window}s")
        if counts["UDP"] >= self.thresholds["UDP_FLOOD_PPS"]: add("UDP_FLOOD", f"{counts['UDP']} UDP packets in {self.window}s")
        if syns >= self.thresholds["SYN_FLOOD_PPS"]: add("SYN_FLOOD", f"{syns} TCP SYN packets in {self.window}s")
        if suspicious_port(dst_port): add("SUSPICIOUS_PORT", f"Destination port {dst_port} is configured as suspicious", dst, "INFO")
        recon_threshold = self.thresholds["RECON_DESTINATIONS"]
        if len(destinations) >= recon_threshold or len(services) >= self.thresholds["RECON_SERVICES"]:
            add("RECON", f"{len(destinations)} destination IPs and {len(services)} services in {self.window}s")
        alerts = []
        for rid, evidence, dest_ip, severity in candidates:
            key = (rid, src, dest_ip or "")
            if now - self.last_alert.get(key, 0) < self.cooldown: continue
            self.last_alert[key] = now
            if len(self.last_alert) > 10000:
                self.last_alert = {old_key: stamp for old_key, stamp in self.last_alert.items() if now - stamp < self.cooldown}
            alert = {"rule_id": rid, "name": self.rules[rid].name, "severity": severity,
                     "src_ip": src, "dst_ip": dest_ip, "protocol": packet.get("protocol"),
                     "description": self.rules[rid].description, "evidence": evidence}
            if self.alert_manager: alert = self.alert_manager.generate(alert)
            alerts.append(alert)
        return alerts
