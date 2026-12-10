"""KUPA passive network intrusion detection CLI."""
import argparse
import ipaddress
import json
import sys
import time
from pathlib import Path

import config
from alerts.manager import AlertManager
from analysis.packet_analyzer import analyze_packet
from analysis.traffic_analyzer import TrafficAnalyzer
from capture.sniffer import list_interfaces, sniff_packets
from detection.engine import DetectionEngine
from discovery.arp_discovery import arp_discover, icmp_discover
from discovery.inventory import DeviceInventory
from discovery.scanner import authorized_network, parse_ports, tcp_connect_scan
from logs.logger import get_logger
from storage.database import Database


def build_pipeline(db):
    alerts = AlertManager(db)
    traffic = TrafficAnalyzer(config.WINDOW_SECONDS)
    engine = DetectionEngine(alerts)
    for rule_id, enabled in db.rule_settings().items():
        if rule_id in engine.rules: engine.set_enabled(rule_id, enabled)
    return alerts, traffic, engine


def parser():
    p = argparse.ArgumentParser(prog="kupa", description="KUPA passive rule-based network intrusion detection system")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("info", help="Show application information")
    sub.add_parser("interfaces", help="List available network interfaces")
    mon = sub.add_parser("monitor", help="Passively monitor live network traffic")
    mon.add_argument("--interface", default=config.DEFAULT_INTERFACE)
    mon.add_argument("--filter", default=config.CAPTURE_FILTER, help="Optional BPF capture filter")
    mon.add_argument("--count", type=int, default=config.CAPTURE_COUNT, help="Stop after this many packets (0 means unlimited)")
    alerts = sub.add_parser("alerts", help="Display recent security alerts")
    alerts.add_argument("--severity", choices=["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
    alerts.add_argument("--limit", type=int, default=20)
    sub.add_parser("stats", help="Display persisted aggregate traffic statistics")
    rules = sub.add_parser("rules", help="List or configure detection rules")
    group = rules.add_mutually_exclusive_group()
    group.add_argument("--enable", metavar="RULE_ID"); group.add_argument("--disable", metavar="RULE_ID")
    alert = sub.add_parser("alert", help="Update an alert status")
    alert.add_argument("--id", required=True, type=int); alert.add_argument("--status", required=True, choices=["NEW", "ACKNOWLEDGED", "RESOLVED"])
    export = sub.add_parser("export", help="Export alerts as JSON or CSV")
    export.add_argument("--format", choices=["json", "csv"], required=True); export.add_argument("--output", required=True)
    analyze = sub.add_parser("analyze", help="Analyze a PCAP file offline")
    analyze.add_argument("--file", required=True)
    discover = sub.add_parser("discover", help="Discover IPv4 devices on an authorized local subnet")
    discover.add_argument("--subnet", help="IPv4 subnet contained within the selected interface network")
    discover.add_argument("--interface", help="Interface to discover on (defaults to the system's default route)")
    discover.add_argument("--icmp", action="store_true", help="Also try rate-limited ICMP echo discovery")
    devices = sub.add_parser("devices", help="List discovered devices or show one device's details")
    devices.add_argument("--details", metavar="IP", help="Show details for a specific inventoried IPv4 address")
    scan = sub.add_parser("scan", help="Check selected TCP ports on one authorized local IPv4 target")
    scan.add_argument("--target", required=True, help="IPv4 address within the selected interface's local subnet")
    scan.add_argument("--ports", default=config.DEFAULT_TCP_PORTS, help="TCP ports/ranges, e.g. 22,80,8000-8010 (max 256)")
    scan.add_argument("--interface", help="Interface defining the authorized local subnet")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    logger = get_logger(log_dir=config.LOG_DIR)
    db = Database(config.DATABASE_PATH)
    alerts, traffic, engine = build_pipeline(db)
    inventory = DeviceInventory(db)
    try:
        if args.command == "info":
            print(f"{config.APP_NAME} {config.VERSION} — passive rule-based NIDS")
        elif args.command == "interfaces":
            for iface in list_interfaces(): print(iface)
        elif args.command == "alerts":
            for row in alerts.recent(args.limit, args.severity): print(f"{row['id']:>5} {row['timestamp']} {row['severity']:<8} {row['rule_id']:<18} {row['src_ip'] or '-'} -> {row['dst_ip'] or '-'} [{row['status']}]")
        elif args.command == "stats":
            stats = db.traffic_stats()
            print(f"Packets summarized: {stats['total_packets']}")
            for protocol, count in sorted(stats["protocols"].items()): print(f"{protocol}: {count}")
        elif args.command == "discover":
            interface, attached, subnet = authorized_network(args.subnet, args.interface, config.DISCOVERY_MAX_HOSTS)
            print(f"Discovering {subnet} on {interface} (attached subnet: {attached})")
            found = arp_discover(subnet, interface, config.DISCOVERY_TIMEOUT, config.DISCOVERY_RATE_SECONDS)
            if args.icmp:
                found += icmp_discover(subnet, found, config.DISCOVERY_ICMP_TIMEOUT, config.DISCOVERY_RATE_SECONDS)
            result = inventory.record_scan(subnet, interface, found)
            for item in found:
                mark = "NEW " if item["ip"] in result["new_ips"] else "    "
                print(f"{mark}{item['ip']:<16} {item.get('mac') or 'MAC unavailable'}")
            print(f"Scan complete: {len(found)} responding devices; {len(result['new_ips'])} newly seen. Missing devices are marked NOT_SEEN, not confirmed offline.")
        elif args.command == "devices":
            result = inventory.devices(args.details)
            if args.details:
                if result is None: raise ValueError(f"No inventory record for {args.details}")
                print(f"IP: {result['ip']}\nMAC: {result['mac'] or 'unknown'}\nStatus: {result['status']}\nFirst seen: {result['first_seen']}\nLast seen: {result['last_seen']}\nLast traffic: {result['last_traffic'] or 'none'}\nTraffic packets: sent={result['tx_packets']} received={result['rx_packets']}\nInterface: {result['interface'] or 'unknown'}\nSubnet: {result['subnet'] or 'unknown'}")
                if result["ports"]:
                    print("Last TCP scan: " + ", ".join(f"{item['port']}={item['state']}" for item in result["ports"]))
            else:
                print(f"{'IP':<16} {'MAC':<19} {'STATUS':<10} {'LAST SEEN'}")
                for item in result: print(f"{item['ip']:<16} {item['mac'] or 'unknown':<19} {item['status']:<10} {item['last_seen']}")
        elif args.command == "scan":
            ports = parse_ports(args.ports, config.TCP_SCAN_MAX_PORTS)
            ip = ipaddress.ip_address(args.target)
            if not isinstance(ip, ipaddress.IPv4Address): raise ValueError("Only IPv4 targets may be scanned")
            interface, network, results = tcp_connect_scan(str(ip), ports, args.interface,
                config.TCP_CONNECT_TIMEOUT, config.TCP_SCAN_RATE_SECONDS)
            inventory.record_ports(str(ip), results)
            print(f"TCP check for {ip} on {interface} ({network}):")
            for port, state in results.items(): print(f"{port}/tcp {state}")
            print("Open ports are inventory information only; they do not imply malicious activity.")
        elif args.command == "rules":
            if args.enable:
                engine.set_enabled(args.enable, True); db.set_rule_enabled(args.enable, True)
            if args.disable:
                engine.set_enabled(args.disable, False); db.set_rule_enabled(args.disable, False)
            for rule in engine.rules.values(): print(f"{'ON ' if rule.enabled else 'OFF'} {rule.rule_id:<18} {rule.severity:<8} {rule.name} (threshold={rule.threshold})")
        elif args.command == "alert":
            if not alerts.set_status(args.id, args.status): raise ValueError(f"Alert {args.id} was not found")
            print(f"Alert {args.id}: {args.status}")
        elif args.command == "export":
            rows = alerts.recent(10000)
            target = Path(args.output)
            if args.format == "json": target.write_text(json.dumps(rows, indent=2), encoding="utf-8")
            else:
                import csv
                with target.open("w", newline="", encoding="utf-8") as stream:
                    writer = csv.DictWriter(stream, fieldnames=rows[0].keys() if rows else ["id", "timestamp", "rule_id", "severity"])
                    writer.writeheader(); writer.writerows(rows)
            print(f"Exported {len(rows)} alerts to {target}")
        elif args.command in {"monitor", "analyze"}:
            offline = args.file if args.command == "analyze" else None
            if offline and not Path(offline).is_file(): raise ValueError(f"PCAP file not found: {offline}")
            if args.command == "monitor" and args.count < 0: raise ValueError("--count cannot be negative")
            interface = getattr(args, "interface", None)
            if args.command == "monitor":
                available = list_interfaces()
                if interface and interface not in available: raise ValueError(f"Interface not found: {interface}")
                print(f"KUPA {config.VERSION} | interface: {interface or 'default'} | Ctrl+C to stop")
            started, count, seen_alerts = time.monotonic(), 0, 0
            def handle(raw):
                nonlocal count, seen_alerts
                summary = analyze_packet(raw); count += 1
                traffic.update(summary); db.store_packet_summary(summary)
                new_alerts = engine.process(summary); seen_alerts += len(new_alerts)
                for item in new_alerts: print(f"\n[{item['severity']}] {item['name']}: {item['src_ip']} — {item['evidence']}")
                if count % 100 == 0 and not offline:
                    print(f"\rPackets {count} | TCP {traffic.protocols['TCP']} UDP {traffic.protocols['UDP']} ICMP {traffic.protocols['ICMP']} | alerts {seen_alerts} | {int(time.monotonic()-started)}s", end="", flush=True)
            try:
                sniff_packets(handle, interface=interface, capture_filter=getattr(args, "filter", ""), count=getattr(args, "count", 0), offline=offline)
            except KeyboardInterrupt:
                logger.info("Capture interrupted by user")
            if not offline: print()
            print(f"Analysis complete: {count} packets, {seen_alerts} alerts, {time.monotonic()-started:.1f}s")
    except (RuntimeError, ValueError, OSError, PermissionError) as exc:
        logger.error("%s", exc)
        print(f"kupa: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
