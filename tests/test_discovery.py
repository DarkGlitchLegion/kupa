import ipaddress
import pytest

from discovery import scanner
from discovery.scanner import parse_ports, authorized_network, tcp_connect_scan
from storage.database import Database


def test_parse_ports_bounds_ranges():
    assert parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    with pytest.raises(ValueError): parse_ports("1-300", maximum=10)
    with pytest.raises(ValueError): parse_ports("0")


def test_authorized_subnet_and_scan_scope(monkeypatch):
    monkeypatch.setattr(scanner, "interface_network", lambda interface=None: ("eth0", ipaddress.ip_network("192.168.1.0/24")))
    assert authorized_network("192.168.1.64/26")[2] == ipaddress.ip_network("192.168.1.64/26")
    with pytest.raises(ValueError): authorized_network("192.168.2.0/24")
    with pytest.raises(ValueError): tcp_connect_scan("203.0.113.1", [80])


def test_inventory_snapshots_and_traffic_association(tmp_path):
    db = Database(tmp_path / "inventory.db")
    first = db.record_discovery("192.168.1.0/24", "eth0", [{"ip":"192.168.1.10", "mac":"aa:bb:cc:dd:ee:ff"}])
    assert first["new_ips"] == {"192.168.1.10"}
    db.store_packet_summary({"timestamp":"2026-01-01T00:00:00+00:00", "protocol":"TCP", "src_ip":"192.168.1.10", "dst_ip":"192.168.1.20"})
    assert db.list_devices("192.168.1.10")["tx_packets"] == 1
    db.record_discovery("192.168.1.0/24", "eth0", [])
    device = db.list_devices("192.168.1.10")
    assert device["status"] == "NOT_SEEN"
    assert device["mac"] == "aa:bb:cc:dd:ee:ff"
