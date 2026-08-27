"""
Automated unit and integration test suite for PCAP Flow Stream & Feature Extraction.
Verifies flow reconstruction, cardinality sketches, timing analysis, and feature vector extraction.
"""
import unittest
import math
from pathlib import Path
import sys

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from schemas.flow import FlowRecord, PacketEvent, FeatureVector
from features.entropy import calculate_shannon_entropy, calculate_normalized_entropy
from features.sketches import StreamingDistinctCounter
from features.timing import compute_inter_arrival_stats
from features.extractor import StreamingFeatureExtractor
from streaming.pcap_streamer import PCAPStreamer, ZeekLogStreamer

class TestEntropy(unittest.TestCase):
    def test_empty_entropy(self):
        self.assertEqual(calculate_shannon_entropy([]), 0.0)
        self.assertEqual(calculate_normalized_entropy([]), 0.0)

    def test_single_value_entropy(self):
        self.assertEqual(calculate_shannon_entropy([80, 80, 80, 80]), 0.0)

    def test_uniform_distribution_entropy(self):
        # 4 equally probable values -> log2(4) = 2.0
        entropy = calculate_shannon_entropy([80, 443, 22, 53])
        self.assertAlmostEqual(entropy, 2.0, places=4)
        self.assertAlmostEqual(calculate_normalized_entropy([80, 443, 22, 53]), 1.0, places=4)

class TestSketches(unittest.TestCase):
    def test_distinct_counter(self):
        hll = StreamingDistinctCounter(precision=12)
        for i in range(100):
            hll.add(f"192.168.1.{i}")
        # HyperLogLog standard error is ~1-2%
        estimated = hll.count()
        self.assertTrue(90 <= estimated <= 110, f"Estimated {estimated} out of bounds for 100 items")

class TestTiming(unittest.TestCase):
    def test_periodic_beacon_timing(self):
        # Perfectly periodic intervals (every 2.0 seconds)
        ts = [100.0, 102.0, 104.0, 106.0, 108.0, 110.0]
        mean, std, jitter_cv, score = compute_inter_arrival_stats(ts)
        self.assertAlmostEqual(mean, 2.0, places=3)
        self.assertAlmostEqual(std, 0.0, places=3)
        self.assertAlmostEqual(jitter_cv, 0.0, places=3)
        self.assertAlmostEqual(score, 1.0, places=3)

    def test_erratic_timing(self):
        # Erratic intervals (0.1s, 5.0s, 0.2s, 10.0s)
        ts = [100.0, 100.1, 105.1, 105.3, 115.3]
        mean, std, jitter_cv, score = compute_inter_arrival_stats(ts)
        self.assertTrue(jitter_cv > 0.8)
        self.assertTrue(score < 0.2)

class TestFeatureExtractor(unittest.TestCase):
    def test_port_scan_features(self):
        extractor = StreamingFeatureExtractor(window_size=30.0)
        src_ip = "192.168.1.100"
        
        # Ingest 20 flows to 20 different ports
        for i in range(20):
            flow = FlowRecord(
                flow_id=f"{src_ip}:50000->10.0.0.1:{i}|tcp",
                start_ts=100.0 + (i * 0.1),
                end_ts=100.0 + (i * 0.1),
                duration=0.0,
                src_ip=src_ip,
                dst_ip="10.0.0.1",
                src_port=50000 + i,
                dst_port=i + 1,
                proto="tcp",
                conn_state="S0",
                orig_bytes=0,
                resp_bytes=0,
                orig_pkts=1,
                resp_pkts=0
            )
            extractor.ingest_flow(flow)
            
        vectors = extractor.extract_features(105.0)
        self.assertEqual(len(vectors), 1)
        fv = vectors[0]
        self.assertEqual(fv.src_ip, src_ip)
        self.assertEqual(fv.conn_count, 20)
        self.assertEqual(fv.unique_dst_ports, 20)
        self.assertEqual(fv.syn_only_ratio, 1.0)
        self.assertEqual(fv.short_lived_ratio, 1.0)
        self.assertTrue(fv.dst_port_entropy > 4.0)

if __name__ == "__main__":
    unittest.main()
