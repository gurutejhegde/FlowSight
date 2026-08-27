"""
FlowSight - End-to-End Threat Detection Pipeline Controller
NullTrace | SIH26145
"""
import time
from typing import Dict, Any, Optional
from detection.threat_types import ThreatClass, SeverityLevel, FlowFeatures, AlertRecord
from detection.rules import RuleEngine
from detection.ml import MLEngine
from detection.anomaly import AnomalyEngine
from detection.fusion import ScoreFusionEngine
from evidence.engine import EvidenceEngine
from schemas.flow import FeatureVector

class FlowSightPipeline:
    """Orchestrates end-to-end detection, tri-engine evaluation, fusion, and evidence generation."""
    
    def __init__(self, confidence_threshold: float = 60.0):
        self.rules = RuleEngine()
        self.ml = MLEngine()
        self.anomaly = AnomalyEngine()
        self.fusion = ScoreFusionEngine(confidence_threshold=confidence_threshold)
        self.evidence = EvidenceEngine()

    def process_flow(self, flow: FlowFeatures) -> AlertRecord:
        """Processes a single FlowFeatures object through the Tri-Engine pipeline."""
        # Step 1: Parallel / Tri-Engine Evaluation
        r_out = self.rules.evaluate(flow)
        m_out = self.ml.evaluate(flow)
        a_out = self.anomaly.evaluate(flow)
        
        # Step 2: Score Fusion & Calibrated Confidence
        fused = self.fusion.fuse(r_out, m_out, a_out)
        
        # Step 3: Evidence Generation & Telemetry Snapshots
        evidence_payload = self.evidence.build_evidence(flow, r_out, m_out, a_out, fused)
        evidence_payload["raw_engine_scores"] = fused.get("raw_scores", {})
        
        # Step 4: Standard Alert Packaging with formatted local timestamp
        current_time_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        
        return AlertRecord(
            timestamp=current_time_str,
            flow_id=flow.flow_id,
            threat_class=fused["threat_class"].value,
            severity=fused["severity"].value,
            confidence_score=fused["confidence"],
            alert_triggered=fused["alert_triggered"],
            evidence=evidence_payload
        )

    def process_feature_vector(self, fv: FeatureVector, dst_ip: str = "", dst_port: int = 0, proto: str = "TCP") -> AlertRecord:
        """Processes a streaming FeatureVector emitted by StreamingFeatureExtractor."""
        flow_features = FlowFeatures.from_feature_vector(fv, dst_ip=dst_ip, dst_port=dst_port, protocol=proto)
        return self.process_flow(flow_features)
