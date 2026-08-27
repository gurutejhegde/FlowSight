"""
FlowSight - Score Fusion & Evidence Engine Validation CLI
NullTrace | SIH26145

Demonstrates the 4 target scenarios:
  1. DEMO 1: PORT SCAN (43 ports / 12 hosts / 8 sec)
  2. DEMO 2: DDOS (Traffic rate spike anomaly)
  3. DEMO 3: C2 BEACON (Periodic communication behavioral anomaly)
  4. DEMO 4: BENIGN TRAFFIC (Normal web browsing - Critical False Positive test)
"""
import sys
import json
from dataclasses import asdict
from pathlib import Path

# Add project root to path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from detection.threat_types import FlowFeatures
from detection.pipeline import FlowSightPipeline
from streaming.pcap_streamer import PCAPStreamer
from features.extractor import StreamingFeatureExtractor

def run_synthetic_benchmark():
    pipeline = FlowSightPipeline()

    print("=" * 80)
    print("FLOWSIGHT SCORE FUSION & EVIDENCE ENGINE DEMO")
    print("NullTrace | SIH26145")
    print("=" * 80)

    # -------------------------------------------------------------
    # DEMO 1: PORT SCAN (43 ports / 12 hosts / 8 sec)
    # -------------------------------------------------------------
    scan_flow = FlowFeatures(
        flow_id="192.168.1.50 -> 10.0.0.0/24 [TCP]",
        src_ip="192.168.1.50",
        dst_ip="10.0.0.1",
        dst_port=0,
        protocol="TCP",
        unique_dst_ports=43,
        unique_dst_hosts=12,
        window_duration_sec=8.0,
        packets_per_sec=120.0
    )

    # -------------------------------------------------------------
    # DEMO 2: DDOS (Traffic rate spike anomaly)
    # -------------------------------------------------------------
    ddos_flow = FlowFeatures(
        flow_id="185.220.101.5 -> 10.0.0.80 [TCP:80]",
        src_ip="185.220.101.5",
        dst_ip="10.0.0.80",
        dst_port=80,
        protocol="TCP",
        packets_per_sec=18500.0,
        bytes_per_sec=12500000.0,
        syn_flag_ratio=0.98,
        src_ip_entropy=0.12
    )

    # -------------------------------------------------------------
    # DEMO 3: C2 BEACON (Periodic communication behavioral anomaly)
    # -------------------------------------------------------------
    beacon_flow = FlowFeatures(
        flow_id="192.168.1.105 -> 198.51.100.44 [TCP:443]",
        src_ip="192.168.1.105",
        dst_ip="198.51.100.44",
        dst_port=443,
        protocol="TCP",
        iat_mean=5.002,
        iat_variance=0.0012,
        payload_size_variance=0.02
    )

    # -------------------------------------------------------------
    # DEMO 4: BENIGN TRAFFIC (Normal web browsing - No Alert)
    # -------------------------------------------------------------
    benign_flow = FlowFeatures(
        flow_id="192.168.1.12 -> 142.250.190.46 [TCP:443]",
        src_ip="192.168.1.12",
        dst_ip="142.250.190.46",
        dst_port=443,
        protocol="TCP",
        unique_dst_ports=1,
        unique_dst_hosts=1,
        window_duration_sec=30.0,
        packets_per_sec=14.2,
        iat_mean=1.85,
        iat_variance=2.45
    )

    test_scenarios = [
        ("DEMO 1: RECONNAISSANCE / PORT SCAN", scan_flow),
        ("DEMO 2: VOLUMETRIC DDOS ATTACK", ddos_flow),
        ("DEMO 3: BOTNET C2 BEACONING", beacon_flow),
        ("DEMO 4: BENIGN ENTERPRISE TRAFFIC (CRITICAL FALSE-POSITIVE TEST)", benign_flow),
    ]

    for title, flow_data in test_scenarios:
        print(f"\n>>> RUNNING {title}")
        alert = pipeline.process_flow(flow_data)
        
        status_icon = "🚨 ALERT FIRED" if alert.alert_triggered else "✅ SUPPRESSED (NORMAL)"
        print(f"Status:            {status_icon}")
        print(f"Threat Class:      {alert.threat_class}")
        print(f"Severity:          {alert.severity}")
        print(f"Confidence Score:  {alert.confidence_score}%")
        print("Standard Alert JSON:")
        print(json.dumps(asdict(alert), indent=2))
        print("-" * 80)

def run_pcap_end_to_end():
    print("\n" + "=" * 80)
    print("FLOWSIGHT END-TO-END PCAP STREAM → FEATURE EXTRACTION → SCORE FUSION")
    print("=" * 80)
    
    pipeline = FlowSightPipeline()
    scenarios_dir = BASE_DIR / "data" / "scenarios"
    
    pcap_scenarios = [
        ("DEMO 1: Port Scan PCAP", scenarios_dir / "port_scan.pcap"),
        ("DEMO 2: DDoS PCAP", scenarios_dir / "ddos.pcap"),
        ("DEMO 3: C2 Beacon PCAP", scenarios_dir / "c2_beacon.pcap"),
        ("DEMO 4: Benign Traffic PCAP", scenarios_dir / "benign_traffic.pcap"),
    ]
    
    for title, pcap_path in pcap_scenarios:
        print(f"\n[*] Processing {title} ({pcap_path.name})...")
        if not pcap_path.exists():
            print(f"[-] Missing {pcap_path}")
            continue
            
        streamer = PCAPStreamer(str(pcap_path), flow_timeout=5.0, speed_multiplier=0.0)
        extractor = StreamingFeatureExtractor(window_size=30.0, slide_size=5.0)
        
        last_ts = 0.0
        for flow in streamer.stream_flows():
            last_ts = flow.end_ts
            extractor.ingest_flow(flow)
            
        feature_vectors = extractor.extract_features(last_ts)
        for fv in feature_vectors:
            alert = pipeline.process_feature_vector(fv)
            status_icon = "🚨 ALERT FIRED" if alert.alert_triggered else "✅ SUPPRESSED (NORMAL)"
            print(f"  ➜ Source IP: {fv.src_ip} | Status: {status_icon} | Threat: {alert.threat_class} | Severity: {alert.severity} | Confidence: {alert.confidence_score}%")

if __name__ == "__main__":
    run_synthetic_benchmark()
    run_pcap_end_to_end()
