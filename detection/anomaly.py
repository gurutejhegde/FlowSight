"""
FlowSight - Statistical & Streaming Anomaly Engine
NullTrace | SIH26145
Calculates statistical Z-Scores, dispersion anomalies, and temporal regularity drops.
"""
import math
from typing import Dict, Any
from detection.threat_types import ThreatClass, FlowFeatures, EngineScore

class AnomalyEngine:
    """Statistical anomaly detector using dynamic Z-Scores and entropy deviance."""
    
    def __init__(self):
        # Baseline statistical profile of normal network traffic
        self.BASELINE_PPS_MEAN = 12.5
        self.BASELINE_PPS_STD = 8.0
        self.BASELINE_PORTS_MEAN = 1.2
        self.BASELINE_PORTS_STD = 0.6
        self.BASELINE_IAT_VAR_MEAN = 1.8
        self.BASELINE_IAT_VAR_STD = 0.9

    def evaluate(self, f: FlowFeatures) -> EngineScore:
        indicators = {}
        
        # -------------------------------------------------------------
        # 1. Volumetric Traffic Rate Anomaly (DDoS)
        # -------------------------------------------------------------
        z_pps = (f.packets_per_sec - self.BASELINE_PPS_MEAN) / self.BASELINE_PPS_STD
        if z_pps > 3.0:
            # Convert Z-Score to continuous anomaly probability [0.5, 0.99]
            score_ddos = round(1.0 - math.exp(-0.4 * z_pps), 4)
            score_ddos = max(0.50, min(0.99, score_ddos))
            
            indicators["z_score_pps"] = round(z_pps, 2)
            indicators["pps_spike_factor"] = round(f.packets_per_sec / max(self.BASELINE_PPS_MEAN, 0.1), 2)
            indicators["statistical_confidence"] = score_ddos
            return EngineScore(score=score_ddos, detected_class=ThreatClass.DDOS, indicators=indicators)
            
        # -------------------------------------------------------------
        # 2. Port / Host Dispersion Anomaly (Port Scan)
        # -------------------------------------------------------------
        z_ports = (f.unique_dst_ports - self.BASELINE_PORTS_MEAN) / self.BASELINE_PORTS_STD
        if z_ports > 4.0 or f.unique_dst_hosts >= 4:
            score_scan = round(1.0 - math.exp(-0.35 * z_ports), 4)
            score_scan = max(0.50, min(0.99, score_scan))
            
            indicators["z_score_dst_ports"] = round(z_ports, 2)
            indicators["unique_dst_ports"] = f.unique_dst_ports
            indicators["unique_dst_hosts"] = f.unique_dst_hosts
            indicators["statistical_confidence"] = score_scan
            return EngineScore(score=score_scan, detected_class=ThreatClass.PORT_SCAN, indicators=indicators)
            
        # -------------------------------------------------------------
        # 3. Temporal Regularity Anomaly (C2 Machine Beaconing)
        # Human web traffic has high IAT variance; botnet C2 has unnaturally low variance
        # -------------------------------------------------------------
        if f.iat_mean > 0.8 and f.iat_variance < 0.05:
            # Measure negative deviance from natural human jitter
            z_regularity = (self.BASELINE_IAT_VAR_MEAN - f.iat_variance) / self.BASELINE_IAT_VAR_STD
            score_beacon = round(1.0 - math.exp(-0.8 * max(z_regularity, 0.5)), 4)
            score_beacon = max(0.50, min(0.98, score_beacon))
            
            indicators["temporal_entropy_drop"] = True
            indicators["z_score_regularity"] = round(z_regularity, 2)
            indicators["measured_iat_variance"] = round(f.iat_variance, 6)
            indicators["statistical_confidence"] = score_beacon
            return EngineScore(score=score_beacon, detected_class=ThreatClass.C2_BEACON, indicators=indicators)
            
        # Benign baseline
        benign_score = round(max(0.01, min(0.06, 0.02 + abs(z_pps) * 0.005)), 4)
        return EngineScore(score=benign_score, detected_class=ThreatClass.BENIGN, indicators={"anomaly_flag": False, "z_score_pps": round(z_pps, 2)})
