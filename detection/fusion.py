"""
FlowSight - Calibrated Score Fusion Engine
NullTrace | SIH26145
"""
from typing import Dict, Any, List
from detection.threat_types import ThreatClass, SeverityLevel, EngineScore

class ScoreFusionEngine:
    """
    Combines outputs from Rules, ML, and Anomaly engines.
    Applies threat-specific weighting and calculates calibrated confidence.
    """
    
    def __init__(self, confidence_threshold: float = 60.0):
        self.confidence_threshold = confidence_threshold
        
        # Dynamic weights: (Rule, ML, Anomaly)
        self.weights: Dict[ThreatClass, List[float]] = {
            ThreatClass.PORT_SCAN: [0.50, 0.25, 0.25],   # Heuristics & fanout are strong
            ThreatClass.DDOS:      [0.25, 0.15, 0.60],   # Statistical rate anomalies dominate
            ThreatClass.C2_BEACON: [0.10, 0.50, 0.40],   # ML & temporal statistics dominate
            ThreatClass.BENIGN:    [0.33, 0.33, 0.34]
        }

    def fuse(self, r_res: EngineScore, m_res: EngineScore, a_res: EngineScore) -> Dict[str, Any]:
        candidates = [r_res.detected_class, m_res.detected_class, a_res.detected_class]
        threat_candidates = [c for c in candidates if c != ThreatClass.BENIGN]
        
        # Determine dominant threat class
        if not threat_candidates:
            target_class = ThreatClass.BENIGN
        else:
            # Pick the class with highest aggregated score across pillars
            target_class = max(threat_candidates, key=lambda c: (
                (r_res.score if r_res.detected_class == c else 0.0) +
                (m_res.score if m_res.detected_class == c else 0.0) +
                (a_res.score if a_res.detected_class == c else 0.0)
            ))
        
        w = self.weights.get(target_class, [0.33, 0.33, 0.34])
        
        # Weighted confidence calculation
        raw_score = (
            (r_res.score if r_res.detected_class == target_class else 0.0) * w[0] +
            (m_res.score if m_res.detected_class == target_class else 0.0) * w[1] +
            (a_res.score if a_res.detected_class == target_class else 0.0) * w[2]
        )
        
        confidence = round(min(raw_score * 100.0, 99.9), 1)
        
        # Determine severity & alert suppression
        if target_class == ThreatClass.BENIGN or confidence < self.confidence_threshold:
            severity = SeverityLevel.NONE
            alert_triggered = False
        elif confidence >= 90.0:
            severity = SeverityLevel.HIGH if target_class != ThreatClass.DDOS else SeverityLevel.CRITICAL
            alert_triggered = True
        elif confidence >= 75.0:
            severity = SeverityLevel.HIGH
            alert_triggered = True
        else:
            severity = SeverityLevel.MEDIUM
            alert_triggered = True
            
        return {
            "threat_class": target_class,
            "confidence": confidence,
            "severity": severity,
            "alert_triggered": alert_triggered,
            "raw_scores": {
                "rule_score": r_res.score,
                "ml_score": m_res.score,
                "anomaly_score": a_res.score
            }
        }
