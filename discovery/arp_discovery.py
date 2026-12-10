"""Rate-limited ARP and optional ICMP host discovery."""
import ipaddress
import shutil
import subprocess
import time


def arp_discover(network, interface, timeout=2.0, interval=0.05):
    """Discover IPv4 neighbors with ARP; returns only responders."""
    try:
        from scapy.all import ARP, Ether, srp
    except ImportError as exc:
        raise RuntimeError("Scapy is required for ARP discovery; install requirements.txt") from exc
    try:
        answered, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=str(network)), iface=interface,
                          timeout=timeout, inter=interval, retry=0, verbose=0, store=True)
    except (OSError, PermissionError) as exc:
        raise RuntimeError(f"ARP discovery failed on {interface}: {exc}") from exc
    seen, devices = set(), []
    for _, reply in answered:
        try:
            address = str(ipaddress.ip_address(reply.psrc))
            if address not in network or address in seen: continue
            seen.add(address)
            devices.append({"ip": address, "mac": str(reply.hwsrc).lower()})
        except (ValueError, AttributeError):
            continue
    return devices


def icmp_discover(network, existing=None, timeout=1.0, interval=0.05):
    """Optionally add hosts answering the system ping utility (no payload retained)."""
    if not shutil.which("ping"):
        raise RuntimeError("The 'ping' utility is required for optional ICMP discovery")
    known = {device["ip"] for device in (existing or [])}
    found = []
    for address in network.hosts():
        ip = str(address)
        if ip in known: continue
        try:
            result = subprocess.run(["ping", "-n", "-c", "1", "-W", str(max(1, int(timeout))), ip],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=timeout + 1, check=False)
        except subprocess.TimeoutExpired:
            result = None
        if result is not None and result.returncode == 0:
            found.append({"ip": ip, "mac": None})
        time.sleep(interval)
    return found
