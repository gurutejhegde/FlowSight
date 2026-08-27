"""
Unit tests for NullTrace Zeek Multi-Log Feature Extractor.
"""
import unittest
import json
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import feature_extractor as fe

class TestZeekMultiExtractor(unittest.TestCase):
    def setUp(self):
        self.fixtures_dir = BASE_DIR / "tests" / "fixtures"
        self.conn_path = self.fixtures_dir / "conn.log"
        self.dns_path = self.fixtures_dir / "dns.log"
        self.ssl_path = self.fixtures_dir / "ssl.log"

    def test_merge_streams(self):
        events = list(fe.merge({'conn': str(self.conn_path), 'dns': str(self.dns_path), 'ssl': str(self.ssl_path)}))
        self.assertEqual(len(events), 8) # 4 conn + 2 dns + 2 ssl
        # Verify chronological order
        timestamps = [e.ts for e in events]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_feature_row_generation(self):
        events = list(fe.merge({'conn': str(self.conn_path), 'dns': str(self.dns_path), 'ssl': str(self.ssl_path)}))
        row = fe.feature_row(events, "10.0.0.10", 985.0, 1015.0, label="test")
        
        self.assertEqual(row["src_ip"], "10.0.0.10")
        self.assertEqual(row["conn_count"], 4)
        self.assertEqual(row["dns_query_count"], 2)
        self.assertEqual(row["tls_session_count"], 2)
        self.assertEqual(row["unique_destination_hosts"], 3)
        self.assertEqual(row["unique_destination_ports"], 3)
        self.assertTrue(row["dns_query_char_entropy"] > 3.0)
        self.assertTrue(row["dns_query_bigram_entropy"] > 4.0)
        self.assertEqual(row["label"], "test")

if __name__ == "__main__":
    unittest.main()
