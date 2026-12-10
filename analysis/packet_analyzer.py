"""Extract metadata from packet objects without retaining payloads.

Scapy layer imports are intentionally avoided here: importing Scapy may probe
system interfaces, while information, alert, and database CLI commands do not
need packet capture privileges.
"""
from datetime import datetime, timezone
from typing import Any


def analyze_packet(packet: Any) -> dict[str, Any]:
    """Return a safe, payload-free packet summary."""
    summary: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(), "src_ip": None,
        "dst_ip": None, "src_port": None, "dst_port": None, "protocol": "OTHER",
        "tcp_flags": "", "size": 0, "icmp_type": None, "icmp_code": None,
    }
    if packet is None:
        return summary
    try:
        summary["size"] = len(bytes(packet))
        stamp = float(getattr(packet, "time", 0) or 0)
        if stamp:
            summary["timestamp"] = datetime.fromtimestamp(stamp, timezone.utc).isoformat()
        get_layer = getattr(packet, "getlayer", None)
        if get_layer is None:
            return summary
        ipv4, ipv6 = get_layer("IP"), get_layer("IPv6")
        ip_layer = ipv4 or ipv6
        if ip_layer is not None:
            summary.update(src_ip=getattr(ip_layer, "src", None), dst_ip=getattr(ip_layer, "dst", None))
        tcp, udp, icmp = get_layer("TCP"), get_layer("UDP"), get_layer("ICMP")
        if tcp is not None:
            summary.update(protocol="TCP", src_port=int(tcp.sport), dst_port=int(tcp.dport), tcp_flags=str(tcp.flags))
        elif udp is not None:
            summary.update(protocol="UDP", src_port=int(udp.sport), dst_port=int(udp.dport))
        elif icmp is not None:
            summary.update(protocol="ICMP", icmp_type=int(icmp.type), icmp_code=int(icmp.code))
        elif ipv6 is not None and getattr(ipv6.payload, "name", "").startswith("ICMPv6"):
            layer = ipv6.payload
            summary.update(protocol="ICMP", icmp_type=int(layer.type), icmp_code=int(layer.code))
        elif ip_layer is not None:
            summary["protocol"] = "IPv6" if ipv6 is not None else "IP"
    except (AttributeError, TypeError, ValueError, IndexError, OSError):
        # Malformed or partially decoded packets should not stop the capture loop.
        pass
    return summary
