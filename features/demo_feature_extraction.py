"""
Interactive Demonstration & Validation CLI for PCAP Flow Stream & Feature Extraction.
Processes each scenario PCAP and prints the extracted feature vectors in structured tables.
"""
import sys
from pathlib import Path

# Add project root to sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from streaming.pcap_streamer import PCAPStreamer
from features.extractor import StreamingFeatureExtractor

def analyze_pcap_scenario(scenario_name: str, pcap_path: Path):
    print("\n" + "="*80)
    print(f"  SCENARIO: {scenario_name}")
    print(f"  PCAP File: {pcap_path}")
    print("="*80)
    
    if not pcap_path.exists():
        print(f"[-] Error: {pcap_path} not found. Please run generators first.")
        return
        
    streamer = PCAPStreamer(str(pcap_path), flow_timeout=5.0, speed_multiplier=0.0)
    extractor = StreamingFeatureExtractor(window_size=30.0, slide_size=5.0)
    
    total_flows = 0
    last_ts = 0.0
    
    print("\n[*] Ingesting packets and reconstructing flow stream...")
    for flow in streamer.stream_flows():
        total_flows += 1
        last_ts = flow.end_ts
        extractor.ingest_flow(flow)
        
    print(f"[+] Reconstructed {total_flows} flow records.")
    
    # Extract window features at end of stream
    feature_vectors = extractor.extract_features(last_ts)
    
    if not feature_vectors:
        print("[-] No feature vectors extracted in current window.")
        return
        
    print(f"\n[+] Extracted {len(feature_vectors)} Feature Vector(s):\n")
    for fv in feature_vectors:
        d = fv.to_dict()
        print(f"  +--- Source IP: {d['src_ip']} (Window: {d['window_start']:.2f} -> {d['window_end']:.2f}) ---+")
        print(f"  | Volumetric / Rate Metrics:")
        print(f"  |   • Connection Count   : {d['conn_count']}")
        print(f"  |   • Connection Rate    : {d['conn_rate']:.2f} flows/sec")
        print(f"  |   • Packet Rate        : {d['packet_rate']:.2f} pkts/sec")
        print(f"  |   • Byte Rate          : {d['byte_rate']:.2f} bytes/sec")
        print(f"  |   • EWMA Rate          : {d['ewma_conn_rate']:.2f}")
        print(f"  |   • Avg Bytes/Conn     : {d['avg_bytes_per_conn']:.1f} bytes")
        print(f"  | Dispersion / Fan-Out Metrics:")
        print(f"  |   • Unique Dst Hosts   : {d['unique_dst_hosts']}")
        print(f"  |   • Unique Dst Ports   : {d['unique_dst_ports']}")
        print(f"  |   • Fan-Out Ratio      : {d['fan_out_ratio']:.2f}")
        print(f"  |   • Port Dispersion    : {d['port_dispersion']:.2f}")
        print(f"  | Behavioral & Flow Quality:")
        print(f"  |   • Short-Lived Ratio  : {d['short_lived_ratio']:.2f} (duration < 0.1s)")
        print(f"  |   • SYN-Only Ratio     : {d['syn_only_ratio']:.2f} (half-open S0 state)")
        print(f"  |   • Avg Flow Duration  : {d['avg_duration']:.4f} sec")
        print(f"  | Temporal & Periodicity (C2 Beacon):")
        print(f"  |   • Inter-Arrival Mean : {d['inter_arrival_mean']:.4f} sec")
        print(f"  |   • Inter-Arrival Std  : {d['inter_arrival_std']:.4f} sec")
        print(f"  |   • Jitter (CV)        : {d['inter_arrival_jitter']:.4f}")
        print(f"  |   • Periodicity Score  : {d['periodicity_score']:.4f} (1.0 = strict periodic)")
        print(f"  | Information Entropy:")
        print(f"  |   • Dst Port Entropy   : {d['dst_port_entropy']:.3f} bits")
        print(f"  |   • Dst IP Entropy     : {d['dst_ip_entropy']:.3f} bits")
        print("  +----------------------------------------------------------------+")

def run_all_demos():
    scenarios_dir = BASE_DIR / "data" / "scenarios"
    
    scenarios = [
        ("DEMO 1: Port Scan (43 ports / 12 hosts / 8s)", scenarios_dir / "port_scan.pcap"),
        ("DEMO 2: DDoS (Traffic rate spike / Volumetric flood)", scenarios_dir / "ddos.pcap"),
        ("DEMO 3: C2 Beacon (Strict periodic communication with low jitter)", scenarios_dir / "c2_beacon.pcap"),
        ("DEMO 4: Benign Traffic (Normal web browsing, DNS, HTTPS)", scenarios_dir / "benign_traffic.pcap"),
    ]
    
    print("\n" + "#"*80)
    print("  FLOWSIGHT / NULLTRACE - FEATURE EXTRACTION VALIDATION SUITE")
    print("  Roadmap Milestone 1: PCAP Flow Stream & Feature Extraction")
    print("#"*80)
    
    for name, path in scenarios:
        analyze_pcap_scenario(name, path)

if __name__ == "__main__":
    run_all_demos()
