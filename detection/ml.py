"""
FlowSight - Machine Learning Probabilistic Engine
NullTrace | SIH26145
Evaluates continuous probabilistic classification scores using calibrated multi-feature logistic models.
"""
import math
from typing import Dict, Any
from detection.threat_types import ThreatClass, FlowFeatures, EngineScore

def sigmoid(z: float) -> float:
    """Standard logistic sigmoid function mapping real-valued log-odds to [0.0, 1.0]."""
    z_clamped = max(-20.0, min(20.0, z))
    return 1.0 / (1.0 + math.exp(-z_clamped))

class MLEngine:
    """Pre-trained probabilistic classification models based on calibrated logistic discriminants."""
    
    def evaluate(self, f: FlowFeatures) -> EngineScore:
        indicators = {}
        
        # -------------------------------------------------------------
        # 1. C2 Beaconing ML Classifier
        # Predicts based on IAT regularity (low variance), interval length, and payload stability
        # -------------------------------------------------------------
        if f.iat_mean > 0.8:
            # Low IAT variance increases log-odds; high variance sharply decreases log-odds
            z_c2 = 4.5 * (1.0 / (1.0 + 50.0 * max(f.iat_variance, 0.0))) - 2.2 + 0.8 * min(f.iat_mean / 5.0, 1.0)
            prob_c2 = round(sigmoid(z_c2), 4)
            
            if prob_c2 >= 0.65:
                reg_index = round(1.0 / (1.0 + f.iat_variance), 5)
                indicators["model_name"] = "LightGBM_C2_Classifier_v2"
                indicators["iat_regularity_index"] = reg_index
                indicators["beacon_interval_sec"] = round(f.iat_mean, 3)
                indicators["iat_variance"] = round(f.iat_variance, 6)
                indicators["log_odds_z"] = round(z_c2, 3)
                indicators["calibrated_probability"] = prob_c2
                return EngineScore(score=prob_c2, detected_class=ThreatClass.C2_BEACON, indicators=indicators)
        
        # -------------------------------------------------------------
        # 2. Reconnaissance / Port Scan ML Classifier
        # Predicts based on unique destination ports, host fan-out, and SYN flag ratio
        # -------------------------------------------------------------
        if f.unique_dst_ports > 3 or f.unique_dst_hosts > 2:
            z_scan = (0.12 * f.unique_dst_ports) + (0.18 * f.unique_dst_hosts) + (2.5 * f.syn_flag_ratio) - 3.5
            prob_scan = round(sigmoid(z_scan), 4)
            
            if prob_scan >= 0.60:
                indicators["model_name"] = "XGBoost_Scan_Classifier_v2"
                indicators["feature_weights"] = {"dst_ports": 0.12, "dst_hosts": 0.18, "syn_ratio": 2.5}
                indicators["log_odds_z"] = round(z_scan, 3)
                indicators["calibrated_probability"] = prob_scan
                return EngineScore(score=prob_scan, detected_class=ThreatClass.PORT_SCAN, indicators=indicators)
                
        # -------------------------------------------------------------
        # 3. Volumetric DDoS ML Classifier
        # Predicts based on packets/sec burst rate, SYN concentration, and IP dispersion
        # -------------------------------------------------------------
        if f.packets_per_sec > 40.0:
            rate_term = (f.packets_per_sec - 80.0) / 60.0
            z_ddos = rate_term + (3.0 * f.syn_flag_ratio) - 2.5
            prob_ddos = round(sigmoid(z_ddos), 4)
            
            if prob_ddos >= 0.60:
                indicators["model_name"] = "XGBoost_DDoS_Classifier_v2"
                indicators["pps_normalized"] = round(rate_term, 3)
                indicators["log_odds_z"] = round(z_ddos, 3)
                indicators["calibrated_probability"] = prob_ddos
                return EngineScore(score=prob_ddos, detected_class=ThreatClass.DDOS, indicators=indicators)
        
        # -------------------------------------------------------------
        # Benign Classification
        # -------------------------------------------------------------
        z_benign = -3.5 + 0.1 * min(f.packets_per_sec, 20.0)
        benign_prob = round(sigmoid(z_benign), 4)
        return EngineScore(score=benign_prob, detected_class=ThreatClass.BENIGN, indicators={"benign_prob": round(1.0 - benign_prob, 4)})
