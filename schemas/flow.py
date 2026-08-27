"""
Data schemas for network packets, flow records, and extracted feature vectors.
"""
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field
import time

class PacketEvent(BaseModel):
    """Represents a single parsed packet from PCAP or live capture."""
    timestamp: float = Field(default_factory=time.time)
    src_ip: str
    dst_ip: str
    src_port: int = 0
    dst_port: int = 0
    proto: str = "tcp"  # "tcp", "udp", "icmp", etc.
    length: int = 0
    tcp_flags: Optional[str] = None  # e.g., "S", "SA", "FA", "PA", "R"
    payload_len: int = 0

class FlowRecord(BaseModel):
    """
    Standardized network flow record representation.
    Compatible with Zeek conn.log and raw packet flow reconstruction.
    """
    flow_id: str
    start_ts: float
    end_ts: float
    duration: float = 0.0
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str = "tcp"
    conn_state: str = "SF"  # e.g., "S0", "SF", "REJ", "RSTO", "RSTR"
    orig_bytes: int = 0
    resp_bytes: int = 0
    orig_pkts: int = 1
    resp_pkts: int = 0
    history: str = "S"
    service: Optional[str] = None
    dns_query: Optional[str] = None
    ja4: Optional[str] = None
    inter_arrival_times: List[float] = Field(default_factory=list)

class FeatureVector(BaseModel):
    """
    Multi-dimensional feature vector extracted over a temporal sliding/tumbling window.
    Designed for the Tri-Engine (Rules, ML, Anomaly) detection pipeline.
    """
    src_ip: str
    window_start: float
    window_end: float
    window_duration: float
    
    # 1. Volume & Rate Features (DDoS / Volumetric Anomaly / Exfiltration)
    conn_count: int = 0
    conn_rate: float = 0.0          # connections / sec
    packet_rate: float = 0.0        # packets / sec
    byte_rate: float = 0.0          # bytes / sec
    bytes_out: float = 0.0
    bytes_in: float = 0.0
    direction_ratio_out_in: float = 1.0  # (bytes_out + 1) / (bytes_in + 1)
    ewma_conn_rate: float = 0.0     # exponentially weighted moving average
    avg_bytes_per_conn: float = 0.0
    
    # 2. Dispersion & Fan-Out Features (Port Scan / Reconnaissance)
    unique_dst_hosts: int = 0       # distinct destination IPs
    unique_dst_ports: int = 0       # distinct destination ports
    unique_src_ports: int = 0
    fan_out_ratio: float = 0.0      # unique_dst_hosts / conn_count
    port_dispersion: float = 0.0    # unique_dst_ports / conn_count
    dst_host_concentration: float = 0.0 # top share ratio of destination hosts
    dst_port_concentration: float = 0.0 # top share ratio of destination ports
    
    # 3. Behavioral & Flow Quality Features
    short_lived_ratio: float = 0.0  # fraction of flows with duration <= 1.0s
    failed_conn_ratio: float = 0.0  # fraction of failed/half-open connections (S0, REJ, RSTO)
    syn_only_ratio: float = 0.0     # fraction of flows that are SYN-only (state S0)
    avg_duration: float = 0.0       # mean flow duration
    duration_std: float = 0.0       # stddev of flow duration
    
    # 4. Temporal & Periodicity Features (C2 Beaconing)
    inter_arrival_mean: float = 0.0 # mean time between connections
    inter_arrival_std: float = 0.0  # stddev of inter-arrival time
    inter_arrival_jitter: float = 0.0 # coefficient of variation (std / mean)
    periodicity_score: float = 0.0  # 0.0 (erratic/benign) to 1.0 (strict periodic beacon)
    
    # 5. Information & Entropy Features (DGA / Tunneling / Port Dispersion)
    dst_port_entropy: float = 0.0   # Shannon entropy of contacted destination ports
    dst_ip_entropy: float = 0.0     # Shannon entropy of contacted destination IPs
    dns_query_count: int = 0
    dns_char_entropy: float = 0.0   # Shannon character entropy of DNS queries
    dns_bigram_entropy: float = 0.0 # Bigram transition entropy of DNS queries
    tls_session_count: int = 0
    tls_unique_ja4_count: int = 0
    
    def to_dict(self) -> Dict[str, Any]:
        return self.model_dump()
