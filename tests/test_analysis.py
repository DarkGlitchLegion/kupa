import pytest
scapy = pytest.importorskip("scapy.all")
from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP
from analysis.packet_analyzer import analyze_packet

def test_ipv4_tcp_udp_icmp():
    assert analyze_packet(Ether()/IP(src="192.0.2.1", dst="192.0.2.2")/TCP(dport=80))['protocol'] == "TCP"
    udp = analyze_packet(Ether()/IP()/UDP(sport=5, dport=53))
    assert udp["protocol"] == "UDP" and udp["dst_port"] == 53
    icmp = analyze_packet(Ether()/IP()/ICMP(type=8, code=0))
    assert (icmp["icmp_type"], icmp["icmp_code"]) == (8, 0)

def test_ipv6():
    packet = analyze_packet(Ether()/IPv6(src="2001:db8::1", dst="2001:db8::2")/UDP(dport=53))
    assert packet["src_ip"] == "2001:db8::1" and packet["protocol"] == "UDP"
