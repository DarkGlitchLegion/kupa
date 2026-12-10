from storage.database import Database
from alerts.manager import AlertManager

def test_alert_storage_and_status(tmp_path):
    db=Database(tmp_path/"test.db")
    manager=AlertManager(db)
    alert=manager.generate({"rule_id":"X","name":"test","severity":"LOW","src_ip":"192.0.2.1","evidence":"hit"})
    assert db.list_alerts()[0]["id"] == alert["id"]
    assert manager.acknowledge(alert["id"])
    assert db.list_alerts()[0]["status"] == "ACKNOWLEDGED"

def test_pcap_offline_pipeline(tmp_path):
    import pytest
    scapy=pytest.importorskip("scapy.all")
    from scapy.all import Ether, IP, TCP, wrpcap
    from analysis.packet_analyzer import analyze_packet
    from detection.engine import DetectionEngine
    path=tmp_path/"sample.pcap"
    wrpcap(str(path), [Ether()/IP(src="192.0.2.1",dst="198.51.100.1")/TCP(dport=p,flags="S") for p in (20,21,22)])
    packets=scapy.rdpcap(str(path))
    engine=DetectionEngine(thresholds={"PORT_SCAN_PORTS":3})
    results=[]
    for packet in packets: results.extend(engine.process(analyze_packet(packet)))
    assert any(a["rule_id"] == "PORT_SCAN" for a in results)
