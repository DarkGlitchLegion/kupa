# KUPA — Lightweight Network Intrusion Detection System

KUPA passively captures traffic with Scapy, extracts packet metadata (never payloads), applies configurable rule and threshold detections, and stores alerts and minute-level packet summaries in SQLite. It does not inject packets, block traffic, or alter firewall rules.

## Install (Arch Linux)

```sh
sudo pacman -Syu python python-pip
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Live capture typically needs root or Linux packet-capture capabilities. With the project venv activated, run `sudo "$(command -v python)" main.py monitor --interface wlan0`; this keeps `sudo` on the same interpreter that has Scapy installed. Use `--filter 'tcp or udp'` for an optional BPF filter. Granting capabilities to a Python interpreter affects every script run by that interpreter; prefer a dedicated capture setup. Offline PCAP analysis and database/alert commands do not need root.

## Commands

```sh
python main.py info
python main.py interfaces
sudo "$(command -v python)" main.py monitor --interface wlan0 --filter 'tcp or udp'
python main.py alerts --severity HIGH
python main.py stats
python main.py rules
python main.py rules --disable PORT_SCAN
python main.py alert --id 1 --status ACKNOWLEDGED
python main.py export --format json --output alerts.json
python main.py analyze --file sample.pcap
sudo "$(command -v python)" main.py discover
sudo "$(command -v python)" main.py discover --subnet 192.168.1.0/24
python main.py devices
python main.py devices --details 192.168.1.10
python main.py scan --target 192.168.1.10 --ports 22,80,443
```

The database defaults to `kupa.db` in the project directory. Edit `config.py` to change database path, log location, time window, thresholds, suspicious ports, and cooldown. Security alerts are stored separately from application logs.

## Network discovery and inventory

Discovery is a separate, explicitly invoked operation. It selects the default-route interface and its attached IPv4 subnet, or accepts a subnet/interface override contained within that attached network. ARP replies provide IP/MAC records; `--icmp` optionally tries rate-limited ping for additional hosts (their MAC may be unavailable). Each completed scan records first/last-seen timestamps. Previously inventoried devices absent from the next scan of that subnet are labeled `NOT_SEEN`, which is not proof they are offline. Passive packet summaries update sent/received packet counts when an IP matches an inventoried device.

The TCP `scan` command makes ordinary TCP connection attempts only to an IPv4 target inside the selected interface's attached subnet. Ports may be listed or ranged and are limited to 256 per invocation. Timeouts and inter-probe delays are configurable in `config.py`. A connection may be reported as open, closed, or no-response; filtered and unreachable states can be indistinguishable. Open ports are inventory data and do not create security alerts. Only scan networks and devices you are authorized to assess.

## Detection rules

- `PORT_SCAN`: many distinct destination ports from one source in the time window.
- `SYN_SCAN`: a high count and ratio of TCP SYN packets without ACK in the window.
- `ICMP_FLOOD`, `UDP_FLOOD`, `SYN_FLOOD`: per-source window counts cross their configured thresholds.
- `SUSPICIOUS_PORT`: configured port match, informational severity.
- `RECON`: many destination IPs or protocol/port services from one source.

Alerts include evidence and are deduplicated by rule/source/destination during the cooldown. Rule enable/disable settings are saved to SQLite. Default thresholds are conservative starting points and should be tuned for the monitored network. SYN scan detection is heuristic: passive capture cannot confirm whether a handshake completed if return traffic is not visible.

## Test and offline workflow

```sh
pytest
python - <<'PY'
from scapy.all import Ether, IP, TCP, wrpcap
wrpcap('/tmp/kupa-demo.pcap', [Ether()/IP(src='192.0.2.10', dst='198.51.100.1')/TCP(sport=40000, dport=p, flags='S') for p in range(1, 31)])
PY
python main.py analyze --file /tmp/kupa-demo.pcap
python main.py alerts
```

## Limits

Capture filters require libpcap support. Interface visibility and packet access depend on system permissions and capture environment (for example, switched networks do not expose unrelated unicast traffic). Traffic rate thresholds count packets per configured sliding window rather than estimating bytes per second. Packet summaries are aggregated for storage; live behavioral state uses bounded in-memory windows.
