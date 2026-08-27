"""
FlowSight - Deterministic Rule Engine
NullTrace | SIH26145
Computes dynamic continuous heuristic scores based on exact distance-to-threshold mathematical models.
"""
import math
from typing import Dict, Any
from detection.threat_types import ThreatClass, FlowFeatures, EngineScore

class RuleEngine:
    """Deterministic, continuous heuristic thresholding engine."""
    
    def evaluate(self, f: FlowFeatures) -> EngineScore:
        indicators = {}
        
        # -------------------------------------------------------------
        # 1. Port / Host Reconnaissance Heuristic
        # -------------------------------------------------------------
        if f.unique_dst_ports >= 5 or f.unique_dst_hosts >= 3:
            fanout_rate = f.unique_dst_ports / max(f.window_duration_sec, 0.1)
            port_factor = min(1.0, f.unique_dst_ports / 30.0)
            host_factor = min(1.0, f.unique_dst_hosts / 10.0)
            syn_factor = max(0.0, min(1.0, f.syn_flag_ratio))
            
            # Continuous dynamic score calculation
            rule_score = round(0.40 * port_factor + 0.35 * host_factor + 0.25 * syn_factor, 4)
            rule_score = max(0.0, min(0.99, rule_score))
            
            if rule_score >= 0.50:
                indicators["fanout_rate_ports_per_sec"] = round(fanout_rate, 2)
                indicators["unique_ports_contacted"] = f.unique_dst_ports
                indicators["unique_hosts_contacted"] = f.unique_dst_hosts
                indicators["syn_ratio"] = round(f.syn_flag_ratio, 3)
                indicators["heuristic_formula"] = f"0.40*({port_factor:.2f}) + 0.35*({host_factor:.2f}) + 0.25*({syn_factor:.2f})"
                return EngineScore(score=rule_score, detected_class=ThreatClass.PORT_SCAN, indicators=indicators)
        
        # -------------------------------------------------------------
        # 2. Volumetric SYN Flood / DDoS Heuristic
        # -------------------------------------------------------------
        if f.packets_per_sec > 50.0 and f.syn_flag_ratio > 0.70:
            pps_factor = min(1.0, f.packets_per_sec / 300.0)
            syn_factor = max(0.0, min(1.0, f.syn_flag_ratio))
            
            rule_score = round(0.55 * pps_factor + 0.45 * syn_factor, 4)
            rule_score = max(0.0, min(0.99, rule_score))
            
            if rule_score >= 0.50:
                indicators["syn_flood_detected"] = True
                indicators["packets_per_sec"] = round(f.packets_per_sec, 2)
                indicators["syn_flag_ratio"] = round(f.syn_flag_ratio, 3)
                indicators["heuristic_formula"] = f"0.55*({pps_factor:.2f}) + 0.45*({syn_factor:.2f})"
                return EngineScore(score=rule_score, detected_class=ThreatClass.DDOS, indicators=indicators)
        
        # -------------------------------------------------------------
        # 3. Regular C2 Beaconing Heuristic
        # -------------------------------------------------------------
        if f.iat_mean > 0.5 and f.iat_variance < 0.10:
            reg_factor = max(0.0, 1.0 - (f.iat_variance / 0.10))
            rule_score = round(0.70 * reg_factor, 4)
            if rule_score >= 0.40:
                indicators["beacon_interval_sec"] = round(f.iat_mean, 3)
                indicators["iat_variance"] = round(f.iat_variance, 6)
                return EngineScore(score=rule_score, detected_class=ThreatClass.C2_BEACON, indicators=indicators)
        
        # Benign Baseline
        benign_score = round(max(0.01, min(0.08, 0.02 + 0.01 * (f.packets_per_sec / 50.0))), 4)
        return EngineScore(score=benign_score, detected_class=ThreatClass.BENIGN, indicators={"rule_match": False, "raw_score": benign_score})
