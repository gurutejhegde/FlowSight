"""
Unit tests for FlowSight Tri-Engine Detection, Score Fusion, and Evidence Engine.
"""
import unittest
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from detection.threat_types import ThreatClass, SeverityLevel, FlowFeatures
from detection.rules import RuleEngine
from detection.ml import MLEngine
from detection.anomaly import AnomalyEngine
from detection.fusion import ScoreFusionEngine
from detection.pipeline import FlowSightPipeline
from evidence.engine import EvidenceEngine

class TestTriEngineDetection(unittest.TestCase):
    def setUp(self):
        self.pipeline = FlowSightPipeline()
        self.rules = RuleEngine()
        self.ml = MLEngine()
        self.anomaly = AnomalyEngine()
        self.fusion = ScoreFusionEngine(confidence_threshold=60.0)

    def test_port_scan_detection(self):
        scan_flow = FlowFeatures(
            flow_id="192.168.1.50 -> 10.0.0.0/24 [TCP]",
            src_ip="192.168.1.50",
            dst_ip="10.0.0.1",
            dst_port=0,
            protocol="TCP",
            unique_dst_ports=43,
            unique_dst_hosts=12,
            window_duration_sec=8.0,
            packets_per_sec=120.0
        )
        alert = self.pipeline.process_flow(scan_flow)
        self.assertTrue(alert.alert_triggered)
        self.assertEqual(alert.threat_class, ThreatClass.PORT_SCAN.value)
        self.assertTrue(alert.confidence_score >= 60.0)
        self.assertIn("why_evidence", alert.evidence)

    def test_ddos_detection(self):
        ddos_flow = FlowFeatures(
            flow_id="185.220.101.5 -> 10.0.0.80 [TCP:80]",
            src_ip="185.220.101.5",
            dst_ip="10.0.0.80",
            dst_port=80,
            protocol="TCP",
            packets_per_sec=18500.0,
            bytes_per_sec=12500000.0,
            syn_flag_ratio=0.98,
            src_ip_entropy=0.12
        )
        alert = self.pipeline.process_flow(ddos_flow)
        self.assertTrue(alert.alert_triggered)
        self.assertEqual(alert.threat_class, ThreatClass.DDOS.value)
        self.assertEqual(alert.severity, SeverityLevel.CRITICAL.value)
        self.assertTrue(alert.confidence_score >= 90.0)

    def test_c2_beacon_detection(self):
        beacon_flow = FlowFeatures(
            flow_id="192.168.1.105 -> 198.51.100.44 [TCP:443]",
            src_ip="192.168.1.105",
            dst_ip="198.51.100.44",
            dst_port=443,
            protocol="TCP",
            iat_mean=5.002,
            iat_variance=0.0012,
            payload_size_variance=0.02
        )
        alert = self.pipeline.process_flow(beacon_flow)
        self.assertTrue(alert.alert_triggered)
        self.assertEqual(alert.threat_class, ThreatClass.C2_BEACON.value)
        self.assertEqual(alert.severity, SeverityLevel.HIGH.value)
        self.assertTrue(alert.confidence_score >= 75.0)

    def test_benign_traffic_suppression(self):
        benign_flow = FlowFeatures(
            flow_id="192.168.1.12 -> 142.250.190.46 [TCP:443]",
            src_ip="192.168.1.12",
            dst_ip="142.250.190.46",
            dst_port=443,
            protocol="TCP",
            unique_dst_ports=1,
            unique_dst_hosts=1,
            window_duration_sec=30.0,
            packets_per_sec=14.2,
            iat_mean=1.85,
            iat_variance=2.45
        )
        alert = self.pipeline.process_flow(benign_flow)
        # CRITICAL TEST: Must NOT trigger an alert
        self.assertFalse(alert.alert_triggered)
        self.assertEqual(alert.threat_class, ThreatClass.BENIGN.value)
        self.assertEqual(alert.severity, SeverityLevel.NONE.value)
        self.assertTrue(alert.confidence_score < 10.0)

if __name__ == "__main__":
    unittest.main()
