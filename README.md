# KUPA — Lightweight Network Intrusion Detection System

KUPA passively captures traffic with Scapy, extracts packet metadata (never payloads), applies configurable rule and threshold detections, and stores alerts and minute-level packet summaries in SQLite. It does not inject packets, block traffic, or alter firewall rules.

## Install (Arch Linux)

```sh
sudo pacman -Syu python python-pip
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Live capture typically needs root or Linux packet-capture capabilities. Run `sudo .venv/bin/python main.py monitor --interface wlan0`; use `--filter 'tcp or udp'` for an optional BPF filter. Granting capabilities to a Python interpreter affects every script run by that interpreter; prefer a dedicated capture setup. Offline PCAP analysis and database/alert commands do not need root.

## Commands

```sh
python main.py info
python main.py interfaces
sudo python main.py monitor --interface wlan0 --filter 'tcp or udp'
python main.py alerts --severity HIGH
python main.py stats
python main.py rules
python main.py rules --disable PORT_SCAN
python main.py alert --id 1 --status ACKNOWLEDGED
python main.py export --format json --output alerts.json
python main.py analyze --file sample.pcap
```

The database defaults to `kupa.db` in the project directory. Edit `config.py` to change database path, log location, time window, thresholds, suspicious ports, and cooldown. Security alerts are stored separately from application logs.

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
