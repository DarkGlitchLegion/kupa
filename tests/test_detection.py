from detection.engine import DetectionEngine

def summary(src="192.0.2.1", dst="198.51.100.1", port=22, protocol="TCP", flags="S"):
    return {"src_ip":src,"dst_ip":dst,"dst_port":port,"protocol":protocol,"tcp_flags":flags}

def test_port_scan_and_dedup():
    engine = DetectionEngine(thresholds={"PORT_SCAN_PORTS": 3}, cooldown=60)
    results=[]
    for port in (20, 21, 22): results += engine.process(summary(port=port))
    assert any(a["rule_id"] == "PORT_SCAN" for a in results)
    assert not any(a["rule_id"] == "PORT_SCAN" for a in engine.process(summary(port=23)))

def test_syn_scan_and_flood():
    engine = DetectionEngine(thresholds={"SYN_SCAN_SYN": 2,"SYN_SCAN_RATIO":0.8,"SYN_FLOOD_PPS":2}, cooldown=0)
    results=[]
    for _ in range(2): results += engine.process(summary())
    assert {a["rule_id"] for a in results} >= {"SYN_SCAN", "SYN_FLOOD"}

def test_udp_and_suspicious_port():
    engine = DetectionEngine(thresholds={"UDP_FLOOD_PPS": 1}, cooldown=0)
    out=engine.process(summary(port=4444, protocol="UDP", flags=""))
    assert {a["rule_id"] for a in out} >= {"UDP_FLOOD", "SUSPICIOUS_PORT"}
