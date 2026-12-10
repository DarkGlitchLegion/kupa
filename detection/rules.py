"""Built-in configurable rule definitions."""
from dataclasses import dataclass


@dataclass
class Rule:
    rule_id: str
    name: str
    description: str
    severity: str
    enabled: bool = True
    threshold: int = 0


def default_rules(thresholds):
    specs = [
        ("PORT_SCAN", "Port scan", "Many destination ports contacted by one source.", "MEDIUM", "PORT_SCAN_PORTS"),
        ("SYN_SCAN", "SYN scan", "Repeated TCP SYN packets without observed ACKs.", "MEDIUM", "SYN_SCAN_SYN"),
        ("ICMP_FLOOD", "ICMP flood", "High ICMP packet rate from one source.", "HIGH", "ICMP_FLOOD_PPS"),
        ("UDP_FLOOD", "UDP flood", "High UDP packet rate from one source.", "HIGH", "UDP_FLOOD_PPS"),
        ("SYN_FLOOD", "SYN flood", "High TCP SYN packet rate from one source.", "HIGH", "SYN_FLOOD_PPS"),
        ("SUSPICIOUS_PORT", "Suspicious port", "Traffic contacted a configured suspicious destination port.", "INFO", "SUSPICIOUS_PORT"),
        ("RECON", "Network reconnaissance", "One source contacted many destination IPs or services.", "MEDIUM", "RECON_DESTINATIONS"),
    ]
    return {rid: Rule(rid, name, desc, sev, True, thresholds.get(key, 0)) for rid, name, desc, sev, key in specs}
