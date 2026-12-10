"""Passive Scapy packet capture."""

def list_interfaces():
    try:
        from scapy.all import get_if_list
        return get_if_list()
    except ImportError as exc: raise RuntimeError("Scapy is required for packet capture") from exc

def sniff_packets(callback, interface=None, capture_filter="", count=0, offline=None):
    """Forward packets to callback; Scapy stop and capture errors are propagated."""
    try: from scapy.all import sniff
    except ImportError as exc: raise RuntimeError("Scapy is required; install requirements.txt") from exc
    sniff(iface=interface, filter=capture_filter or None, prn=callback, store=False,
          count=max(0, int(count)), offline=offline)
