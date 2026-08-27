"""
FlowSight - Explainable Evidence Engine
NullTrace | SIH26145
"""
from typing import Dict, Any
from detection.threat_types import FlowFeatures, EngineScore

class EvidenceEngine:
    """Compiles human-readable reasoning and statistical proof for SOC analysts."""
    
    @staticmethod
    def build_evidence(
        f: FlowFeatures,
        r: EngineScore,
        m: EngineScore,
        a: EngineScore,
        fusion: Dict[str, Any]
    ) -> Dict[str, Any]:
        return {
            "what": f"Detected potential {fusion['threat_class'].value}",
            "why_evidence": {
                "rule_indicators": r.indicators,
                "ml_indicators": m.indicators,
                "anomaly_indicators": a.indicators,
            },
            "flow_telemetry_snapshot": {
                "packets_per_sec": f.packets_per_sec,
                "iat_variance": f.iat_variance,
                "unique_ports": f.unique_dst_ports,
                "unique_hosts": f.unique_dst_hosts,
                "window_sec": f.window_duration_sec
            }
        }
