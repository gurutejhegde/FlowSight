"""
Scenario PCAP Generator for FlowSight / NullTrace Demo Pipeline.
Generates realistic PCAP datasets matching all 4 roadmap demo scenarios with current real-world timestamps:
  1. DEMO 1: Port Scan (43 ports / 12 hosts / 8 sec)
  2. DEMO 2: DDoS (Traffic rate spike / Volumetric SYN flood)
  3. DEMO 3: C2 Beacon (Strict periodic beaconing with minimal jitter)
  4. DEMO 4: Benign Traffic (Realistic web browsing, DNS queries, HTTPS handshakes)
"""
import os
import time
import random
from pathlib import Path
from scapy.all import wrpcap, Ether, IP, TCP, UDP, DNS, DNSQR, Raw

BASE_DATA_DIR = Path(__file__).resolve().parent.parent / "scenarios"

def generate_port_scan_pcap(output_path: Path):
    """
    Demo 1: Port Scan
    43 ports across 12 distinct hosts within 8 seconds.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pkts = []
    base_ts = time.time() - 25.0  # Occurred 25 seconds ago
    scanner_ip = "192.168.1.105"
    
    # 12 target hosts
    target_hosts = [f"10.0.0.{i}" for i in range(10, 22)]
    # 43 target ports
    target_ports = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
        1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888,
        9000, 9092, 9200, 9300, 11211, 27017, 28017, 50000, 50070, 50075, 8081,
        8082, 8880, 8008, 8088, 8090
    ]
    
    time_step = 8.0 / len(target_ports)
    for i, port in enumerate(target_ports):
        dst_ip = target_hosts[i % len(target_hosts)]
        sport = 45000 + i
        t = base_ts + (i * time_step) + random.uniform(0.001, 0.005)
        
        # TCP SYN probe
        pkt = Ether() / IP(src=scanner_ip, dst=dst_ip) / TCP(sport=sport, dport=port, flags="S", seq=1000 + i)
        pkt.time = t
        pkts.append(pkt)
        
    wrpcap(str(output_path), pkts)
    print(f"[+] Demo 1: Port Scan PCAP generated ({len(pkts)} packets, {len(target_ports)} ports, {len(target_hosts)} hosts) -> {output_path}")

def generate_ddos_pcap(output_path: Path):
    """
    Demo 2: DDoS
    High-volume traffic rate spike / SYN flood attack.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pkts = []
    base_ts = time.time() - 20.0
    victim_ip = "10.0.0.50"
    victim_port = 80
    attacker_ip = "192.168.1.200"
    
    # 500 SYN packets in a 2-second intense burst (250 packets/sec spike)
    for i in range(500):
        t = base_ts + (i * 0.004) + random.uniform(0.0001, 0.0003)
        sport = 1024 + (i % 60000)
        pkt = Ether() / IP(src=attacker_ip, dst=victim_ip) / TCP(sport=sport, dport=victim_port, flags="S", seq=random.randint(10000, 999999))
        pkt.time = t
        pkts.append(pkt)
        
    wrpcap(str(output_path), pkts)
    print(f"[+] Demo 2: DDoS SYN Flood PCAP generated ({len(pkts)} packets) -> {output_path}")

def generate_c2_beacon_pcap(output_path: Path):
    """
    Demo 3: C2 Beacon
    Periodic beaconing at regular 2.0s intervals with low jitter.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pkts = []
    base_ts = time.time() - 32.0
    infected_ip = "192.168.1.88"
    c2_server_ip = "203.0.113.50"
    c2_port = 8443
    
    # 15 periodic beacon heartbeats every 2.0 seconds with tiny jitter (0.02s)
    for i in range(15):
        beacon_time = base_ts + (i * 2.0) + random.uniform(-0.015, 0.015)
        sport = 50000 + i
        
        # 1. SYN
        syn_pkt = Ether() / IP(src=infected_ip, dst=c2_server_ip) / TCP(sport=sport, dport=c2_port, flags="S", seq=100)
        syn_pkt.time = beacon_time
        pkts.append(syn_pkt)
        
        # 2. SYN-ACK from C2
        synack_pkt = Ether() / IP(src=c2_server_ip, dst=infected_ip) / TCP(sport=c2_port, dport=sport, flags="SA", seq=500, ack=101)
        synack_pkt.time = beacon_time + 0.002
        pkts.append(synack_pkt)
        
        # 3. Beacon data payload (heartbeat message)
        data_pkt = Ether() / IP(src=infected_ip, dst=c2_server_ip) / TCP(sport=sport, dport=c2_port, flags="PA", seq=101, ack=501) / Raw(load=b"BEACON_ID=99881;STATUS=ACTIVE")
        data_pkt.time = beacon_time + 0.005
        pkts.append(data_pkt)
        
        # 4. FIN/ACK close
        fin_pkt = Ether() / IP(src=infected_ip, dst=c2_server_ip) / TCP(sport=sport, dport=c2_port, flags="FA", seq=131, ack=501)
        fin_pkt.time = beacon_time + 0.010
        pkts.append(fin_pkt)
        
    wrpcap(str(output_path), pkts)
    print(f"[+] Demo 3: C2 Beacon PCAP generated ({len(pkts)} packets, 15 periodic intervals) -> {output_path}")

def generate_benign_pcap(output_path: Path):
    """
    Demo 4: Benign Traffic
    Realistic web browsing, HTTPS handshakes, DNS queries, natural variable jitter.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pkts = []
    base_ts = time.time() - 10.0
    client_ip = "192.168.1.15"
    dns_server = "8.8.8.8"
    web_server_1 = "142.250.190.46"  # Google
    web_server_2 = "151.101.1.140"   # CDN
    
    current_time = base_ts
    
    # 1. DNS Query & Response
    dns_query = Ether() / IP(src=client_ip, dst=dns_server) / UDP(sport=53211, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    dns_query.time = current_time
    pkts.append(dns_query)
    
    dns_resp = Ether() / IP(src=dns_server, dst=client_ip) / UDP(sport=53, dport=53211) / DNS(id=dns_query[DNS].id, qr=1, aa=1, qd=DNSQR(qname="example.com"))
    dns_resp.time = current_time + 0.015
    pkts.append(dns_resp)
    
    # 2. HTTPS Session 1 (3-way handshake + Data + Teardown)
    current_time += 0.5
    sport1 = 49152
    # SYN
    p1 = Ether() / IP(src=client_ip, dst=web_server_1) / TCP(sport=sport1, dport=443, flags="S", seq=100)
    p1.time = current_time
    pkts.append(p1)
    # SYN-ACK
    p2 = Ether() / IP(src=web_server_1, dst=client_ip) / TCP(sport=443, dport=sport1, flags="SA", seq=1000, ack=101)
    p2.time = current_time + 0.02
    pkts.append(p2)
    # ACK + TLS Client Hello
    p3 = Ether() / IP(src=client_ip, dst=web_server_1) / TCP(sport=sport1, dport=443, flags="PA", seq=101, ack=1001) / Raw(load=b"TLS_CLIENT_HELLO" * 10)
    p3.time = current_time + 0.03
    pkts.append(p3)
    # TLS Response
    p4 = Ether() / IP(src=web_server_1, dst=client_ip) / TCP(sport=443, dport=sport1, flags="PA", seq=1001, ack=261) / Raw(load=b"TLS_SERVER_HELLO_CERT" * 30)
    p4.time = current_time + 0.08
    pkts.append(p4)
    # Teardown
    p5 = Ether() / IP(src=client_ip, dst=web_server_1) / TCP(sport=sport1, dport=443, flags="FA", seq=261, ack=1601)
    p5.time = current_time + 1.2
    pkts.append(p5)
    
    # 3. HTTP Session 2 (Varied timing interval ~3.5s later)
    current_time += 3.5
    sport2 = 49153
    p6 = Ether() / IP(src=client_ip, dst=web_server_2) / TCP(sport=sport2, dport=80, flags="S", seq=200)
    p6.time = current_time
    pkts.append(p6)
    p7 = Ether() / IP(src=web_server_2, dst=client_ip) / TCP(sport=80, dport=sport2, flags="SA", seq=2000, ack=201)
    p7.time = current_time + 0.025
    pkts.append(p7)
    p8 = Ether() / IP(src=client_ip, dst=web_server_2) / TCP(sport=sport2, dport=80, flags="PA", seq=201, ack=2001) / Raw(load=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
    p8.time = current_time + 0.03
    pkts.append(p8)
    p9 = Ether() / IP(src=web_server_2, dst=client_ip) / TCP(sport=80, dport=sport2, flags="PA", seq=2001, ack=250) / Raw(load=b"HTTP/1.1 200 OK\r\nContent-Length: 45\r\n\r\n<html><body>Hello World</body></html>")
    p9.time = current_time + 0.07
    pkts.append(p9)
    p10 = Ether() / IP(src=client_ip, dst=web_server_2) / TCP(sport=sport2, dport=80, flags="FA", seq=250, ack=2080)
    p10.time = current_time + 0.5
    pkts.append(p10)
    
    wrpcap(str(output_path), pkts)
    print(f"[+] Demo 4: Benign Traffic PCAP generated ({len(pkts)} packets) -> {output_path}")

def generate_all():
    print(f"=== Generating PCAP Scenarios with Current System Timestamps ({time.strftime('%Y-%m-%d %H:%M:%S')}) ===")
    generate_port_scan_pcap(BASE_DATA_DIR / "port_scan.pcap")
    generate_ddos_pcap(BASE_DATA_DIR / "ddos.pcap")
    generate_c2_beacon_pcap(BASE_DATA_DIR / "c2_beacon.pcap")
    generate_benign_pcap(BASE_DATA_DIR / "benign_traffic.pcap")
    print("=== All 4 Scenario PCAPs Successfully Generated ===")

if __name__ == "__main__":
    generate_all()
