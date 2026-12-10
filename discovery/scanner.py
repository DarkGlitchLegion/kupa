"""Local interface and subnet selection for explicitly scoped discovery."""
import ipaddress
import json
import shutil
import socket
import subprocess
import time


def interface_network(interface=None):
    """Return (interface name, interface IPv4 network) using Linux iproute2."""
    if not shutil.which("ip"):
        raise RuntimeError("The 'ip' command (iproute2) is required for interface discovery")
    try:
        addresses = json.loads(subprocess.run(["ip", "-j", "-4", "addr", "show"], check=True,
            capture_output=True, text=True, timeout=5).stdout)
        if interface is None:
            routes = json.loads(subprocess.run(["ip", "-j", "-4", "route", "show", "default"], check=True,
                capture_output=True, text=True, timeout=5).stdout)
            interface = routes[0].get("dev") if routes else None
        candidates = []
        for item in addresses:
            if interface and item.get("ifname") != interface: continue
            if item.get("ifname") == "lo": continue
            for info in item.get("addr_info", []):
                if info.get("family") != "inet" or info.get("scope") == "host": continue
                addr = ipaddress.ip_address(info["local"])
                if addr.is_link_local: continue
                candidates.append((item["ifname"], ipaddress.ip_network(f"{addr}/{info['prefixlen']}", strict=False)))
        if not candidates:
            label = f" on interface {interface}" if interface else ""
            raise ValueError(f"No usable local IPv4 subnet found{label}")
        return candidates[0]
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError) as exc:
        raise RuntimeError(f"Could not determine local IPv4 interface/subnet: {exc}") from exc


def authorized_network(subnet=None, interface=None, max_hosts=4096):
    """Resolve requested subnet and ensure it stays inside the attached local network."""
    iface, attached = interface_network(interface)
    network = attached if subnet is None else ipaddress.ip_network(subnet, strict=False)
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("Only IPv4 subnets are supported for discovery")
    if not network.subnet_of(attached):
        raise ValueError(f"Requested subnet {network} is outside {iface}'s local subnet {attached}")
    if network.num_addresses > max_hosts:
        raise ValueError(f"Subnet {network} has {network.num_addresses} addresses; limit is {max_hosts}")
    return iface, attached, network


def parse_ports(value, maximum=256):
    """Parse comma-separated TCP ports and ranges, bounded to a safe count."""
    ports = set()
    try:
        for part in value.split(","):
            part = part.strip()
            if not part: raise ValueError
            if "-" in part:
                first, last = (int(piece) for piece in part.split("-", 1))
                if last < first: raise ValueError
                ports.update(range(first, last + 1))
            else:
                ports.add(int(part))
    except (ValueError, TypeError) as exc:
        raise ValueError("Ports must be comma-separated numbers or ranges, such as 22,80,8000-8010") from exc
    if not ports or any(port < 1 or port > 65535 for port in ports):
        raise ValueError("TCP ports must be between 1 and 65535")
    if len(ports) > maximum:
        raise ValueError(f"At most {maximum} unique TCP ports may be scanned per command")
    return sorted(ports)


def tcp_connect_scan(target, ports, interface=None, timeout=0.5, interval=0.1):
    """Attempt bounded TCP connects to one IPv4 target on its attached subnet."""
    address = ipaddress.ip_address(target)
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError("Only IPv4 targets may be scanned")
    iface, network = interface_network(interface)
    if address not in network:
        raise ValueError(f"Target {address} is outside {iface}'s authorized local subnet {network}")
    results = {}
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            result = sock.connect_ex((str(address), int(port)))
            results[int(port)] = "open" if result == 0 else ("closed" if result in {111, 10061} else "no-response")
        finally:
            sock.close()
        time.sleep(interval)
    return iface, network, results
