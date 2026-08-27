"""
FlowSight - Threat Classes, Severity Levels, and Core Data Structures.
NullTrace | SIH26145
"""
from enum import Enum
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, List
from schemas.flow import FeatureVector

class ThreatClass(str, Enum):
    PORT_SCAN = "Reconnaissance / Port Scan"
    DDOS = "Volumetric / Protocol DDoS"
    C2_BEACON = "Botnet C2 Beaconing"
    MALWARE_ENC = "Encrypted Malware (TLS/QUIC)"
    DNS_TUNNEL = "DNS Tunneling / DGA"
    EXFILTRATION = "Data Exfiltration"
    BENIGN = "Benign Traffic"

class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NONE = "NONE"

@dataclass
class FlowFeatures:
    """Unidirectional Flow Features extracted over a sliding window."""
    flow_id: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    
    # Reconnaissance Metrics
    unique_dst_ports: int = 1
    unique_dst_hosts: int = 1
    window_duration_sec: float = 1.0
    
    # Volumetric / DDoS Metrics
    packets_per_sec: float = 0.0
    bytes_per_sec: float = 0.0
    syn_flag_ratio: float = 0.0
    src_ip_entropy: float = 1.0  # Normalized (0.0 to 1.0)
    
    # C2 Beaconing Metrics
    iat_mean: float = 0.0        # Inter-arrival time mean (seconds)
    iat_variance: float = 1.0    # Lower = highly periodic
    payload_size_variance: float = 1.0
    
    # TLS / DNS Metadata
    ja4_hash: Optional[str] = None
    dns_query_entropy: float = 0.0

    @classmethod
    def from_feature_vector(cls, fv: FeatureVector, dst_ip: str = "", dst_port: int = 0, protocol: str = "TCP") -> "FlowFeatures":
        """Converts a Streaming FeatureVector into FlowFeatures for detection."""
        # Calculate IAT variance from stddev (variance = std^2)
        iat_var = (fv.inter_arrival_std ** 2) if fv.inter_arrival_std > 0 else (0.001 if fv.periodicity_score > 0.8 else 2.5)
        
        # Calculate effective rate considering EWMA burst spikes
        effective_pps = max(fv.packet_rate, fv.ewma_conn_rate)
        
        return cls(
            flow_id=f"{fv.src_ip} -> {dst_ip or 'GLOBAL'} [{protocol}]",
            src_ip=fv.src_ip,
            dst_ip=dst_ip or "0.0.0.0",
            dst_port=dst_port,
            protocol=protocol,
            unique_dst_ports=fv.unique_dst_ports,
            unique_dst_hosts=fv.unique_dst_hosts,
            window_duration_sec=fv.window_duration,
            packets_per_sec=effective_pps,
            bytes_per_sec=fv.byte_rate,
            syn_flag_ratio=fv.syn_only_ratio,
            src_ip_entropy=fv.dst_ip_entropy,
            iat_mean=fv.inter_arrival_mean,
            iat_variance=iat_var,
            payload_size_variance=0.02 if fv.periodicity_score > 0.8 else 1.0
        )

@dataclass
class EngineScore:
    """Individual assessment from an analytical pillar (0.0 to 1.0)."""
    score: float
    detected_class: ThreatClass
    indicators: Dict[str, Any] = field(default_factory=dict)

@dataclass
class AlertRecord:
    """Standardized SIEM/SOC Alert Record."""
    timestamp: str
    flow_id: str
    threat_class: str
    severity: str
    confidence_score: float
    alert_triggered: bool
    evidence: Dict[str, Any]
