"""
Streaming Feature Extraction Engine for FlowSight / NullTrace.
Computes multi-dimensional behavioral, volumetric, dispersion, temporal, DNS, and TLS feature vectors
over sliding or tumbling time windows from ingested flow records.
"""
import duckdb
import math
from typing import List, Dict, Any, Optional
from collections import defaultdict, Counter

from schemas.flow import FlowRecord, FeatureVector
from features.entropy import calculate_shannon_entropy
from features.timing import compute_inter_arrival_stats
from features.sketches import StreamingDistinctCounter

FAILED_STATES = {"S0", "REJ", "RSTO", "RSTR", "RSTOS0", "RSTRH", "OTH"}

class StreamingFeatureExtractor:
    """
    Online windowed feature extractor maintaining in-memory DuckDB flow tables
    and streaming sketches for real-time threat detection.
    """
    def __init__(self, window_size: float = 30.0, slide_size: float = 5.0, ewma_alpha: float = 0.15):
        self.window_size = window_size
        self.slide_size = slide_size
        self.ewma_alpha = ewma_alpha
        
        # In-memory DuckDB for fast SQL window aggregations
        self.conn = duckdb.connect(":memory:")
        self._init_tables()
        
        # In-memory state tracking per source IP
        self._ewma_rates: Dict[str, float] = defaultdict(float)
        self._last_flow_ts: Dict[str, float] = {}
        self._flow_timestamps: Dict[str, List[float]] = defaultdict(list)
        self._dst_ports: Dict[str, List[int]] = defaultdict(list)
        self._dst_ips: Dict[str, List[str]] = defaultdict(list)
        self._dns_queries: Dict[str, List[str]] = defaultdict(list)
        self._ja4_hashes: Dict[str, List[str]] = defaultdict(list)
        
        self.last_eval_time: float = 0.0

    def _init_tables(self):
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS flows (
                flow_id VARCHAR,
                ts DOUBLE,
                end_ts DOUBLE,
                src_ip VARCHAR,
                dst_ip VARCHAR,
                src_port INTEGER,
                dst_port INTEGER,
                proto VARCHAR,
                conn_state VARCHAR,
                duration DOUBLE,
                orig_bytes BIGINT,
                resp_bytes BIGINT,
                orig_pkts INTEGER,
                resp_pkts INTEGER
            )
        """)

    def ingest_flow(self, flow: FlowRecord) -> None:
        """Ingests a single flow record into the streaming state."""
        self.conn.execute("""
            INSERT INTO flows VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            flow.flow_id, flow.start_ts, flow.end_ts, flow.src_ip, flow.dst_ip,
            flow.src_port, flow.dst_port, flow.proto, flow.conn_state, flow.duration,
            flow.orig_bytes, flow.resp_bytes, flow.orig_pkts, flow.resp_pkts
        ))
        
        src_ip = flow.src_ip
        self._flow_timestamps[src_ip].append(flow.start_ts)
        self._dst_ports[src_ip].append(flow.dst_port)
        self._dst_ips[src_ip].append(flow.dst_ip)
        if flow.dns_query:
            self._dns_queries[src_ip].append(flow.dns_query)
        if flow.ja4:
            self._ja4_hashes[src_ip].append(flow.ja4)
        
        # Update EWMA rate
        if src_ip in self._last_flow_ts:
            dt = max(flow.start_ts - self._last_flow_ts[src_ip], 0.001)
            instant_rate = 1.0 / dt
            self._ewma_rates[src_ip] = (self.ewma_alpha * instant_rate) + ((1.0 - self.ewma_alpha) * self._ewma_rates[src_ip])
        else:
            self._ewma_rates[src_ip] = 1.0
            
        self._last_flow_ts[src_ip] = flow.start_ts
        if self.last_eval_time == 0.0:
            self.last_eval_time = flow.start_ts

    def should_evaluate(self, current_ts: float) -> bool:
        """Checks if the window slide interval has elapsed."""
        if self.last_eval_time == 0.0:
            return False
        return (current_ts - self.last_eval_time) >= self.slide_size

    def extract_features(self, current_ts: float) -> List[FeatureVector]:
        """
        Extracts multi-dimensional FeatureVectors for all active source IPs
        in the window [current_ts - window_size, current_ts].
        """
        window_start = current_ts - self.window_size
        window_end = current_ts
        
        query = """
            SELECT 
                src_ip,
                COUNT(*) AS conn_count,
                SUM(orig_pkts + resp_pkts) AS total_pkts,
                SUM(orig_bytes) AS bytes_out,
                SUM(resp_bytes) AS bytes_in,
                SUM(orig_bytes + resp_bytes) AS total_bytes,
                COUNT(DISTINCT dst_ip) AS unique_dst_hosts,
                COUNT(DISTINCT dst_port) AS unique_dst_ports,
                COUNT(DISTINCT src_port) AS unique_src_ports,
                AVG(duration) AS avg_duration,
                STDDEV(duration) AS duration_std,
                SUM(CASE WHEN duration <= 1.0 THEN 1 ELSE 0 END)::DOUBLE / COUNT(*) AS short_lived_ratio,
                SUM(CASE WHEN conn_state = 'S0' THEN 1 ELSE 0 END)::DOUBLE / COUNT(*) AS syn_only_ratio,
                SUM(CASE WHEN conn_state IN ('S0','REJ','RSTO','RSTR','RSTOS0','RSTRH','OTH') THEN 1 ELSE 0 END)::DOUBLE / COUNT(*) AS failed_conn_ratio
            FROM flows
            WHERE ts >= ? AND ts <= ?
            GROUP BY src_ip
        """
        
        df = self.conn.execute(query, (window_start, window_end)).fetchdf()
        feature_vectors = []
        
        for _, row in df.iterrows():
            src_ip = str(row["src_ip"])
            conn_count = int(row["conn_count"])
            total_pkts = int(row["total_pkts"] or 0)
            bytes_out = float(row["bytes_out"] or 0.0)
            bytes_in = float(row["bytes_in"] or 0.0)
            total_bytes = float(row["total_bytes"] or 0.0)
            unique_dst_hosts = int(row["unique_dst_hosts"] or 0)
            unique_dst_ports = int(row["unique_dst_ports"] or 0)
            unique_src_ports = int(row["unique_src_ports"] or 0)
            
            # Rate & Volume metrics
            effective_window = max(self.window_size, 0.001)
            conn_rate = conn_count / effective_window
            packet_rate = total_pkts / effective_window
            byte_rate = total_bytes / effective_window
            avg_bytes_per_conn = total_bytes / conn_count if conn_count > 0 else 0.0
            direction_ratio_out_in = (bytes_out + 1.0) / (bytes_in + 1.0)
            
            # Dispersion metrics
            fan_out_ratio = unique_dst_hosts / conn_count if conn_count > 0 else 0.0
            port_dispersion = unique_dst_ports / conn_count if conn_count > 0 else 0.0
            
            # Temporal & Timing metrics
            timestamps = [t for t in self._flow_timestamps[src_ip] if window_start <= t <= window_end]
            mean_ia, std_ia, jitter_cv, periodicity_score = compute_inter_arrival_stats(timestamps)
            
            # Entropy and Concentration metrics
            ports_in_win = [p for i, p in enumerate(self._dst_ports[src_ip]) if i < len(self._flow_timestamps[src_ip]) and window_start <= self._flow_timestamps[src_ip][i] <= window_end]
            ips_in_win = [ip for i, ip in enumerate(self._dst_ips[src_ip]) if i < len(self._flow_timestamps[src_ip]) and window_start <= self._flow_timestamps[src_ip][i] <= window_end]
            
            dst_port_entropy = calculate_shannon_entropy(ports_in_win)
            dst_ip_entropy = calculate_shannon_entropy(ips_in_win)
            
            dst_host_conc = max(Counter(ips_in_win).values()) / len(ips_in_win) if ips_in_win else 0.0
            dst_port_conc = max(Counter(ports_in_win).values()) / len(ports_in_win) if ports_in_win else 0.0
            
            # DNS and TLS features
            dns_qs = self._dns_queries.get(src_ip, [])
            dns_query_count = len(dns_qs)
            all_qs = "".join(dns_qs)
            dns_char_entropy = calculate_shannon_entropy(list(all_qs)) if all_qs else 0.0
            bigrams = [all_qs[i:i+2] for i in range(len(all_qs)-1)] if len(all_qs) > 1 else []
            dns_bigram_entropy = calculate_shannon_entropy(bigrams) if bigrams else 0.0
            
            ja4_list = self._ja4_hashes.get(src_ip, [])
            tls_session_count = len(ja4_list)
            tls_unique_ja4_count = len(set(ja4_list))
            
            fv = FeatureVector(
                src_ip=src_ip,
                window_start=window_start,
                window_end=window_end,
                window_duration=self.window_size,
                conn_count=conn_count,
                conn_rate=conn_rate,
                packet_rate=packet_rate,
                byte_rate=byte_rate,
                bytes_out=bytes_out,
                bytes_in=bytes_in,
                direction_ratio_out_in=direction_ratio_out_in,
                ewma_conn_rate=self._ewma_rates.get(src_ip, conn_rate),
                avg_bytes_per_conn=avg_bytes_per_conn,
                unique_dst_hosts=unique_dst_hosts,
                unique_dst_ports=unique_dst_ports,
                unique_src_ports=unique_src_ports,
                fan_out_ratio=fan_out_ratio,
                port_dispersion=port_dispersion,
                dst_host_concentration=dst_host_conc,
                dst_port_concentration=dst_port_conc,
                short_lived_ratio=float(row["short_lived_ratio"] or 0.0),
                failed_conn_ratio=float(row["failed_conn_ratio"] or 0.0),
                syn_only_ratio=float(row["syn_only_ratio"] or 0.0),
                avg_duration=float(row["avg_duration"] or 0.0),
                duration_std=float(row["duration_std"] or 0.0),
                inter_arrival_mean=mean_ia,
                inter_arrival_std=std_ia,
                inter_arrival_jitter=jitter_cv,
                periodicity_score=periodicity_score,
                dst_port_entropy=dst_port_entropy,
                dst_ip_entropy=dst_ip_entropy,
                dns_query_count=dns_query_count,
                dns_char_entropy=dns_char_entropy,
                dns_bigram_entropy=dns_bigram_entropy,
                tls_session_count=tls_session_count,
                tls_unique_ja4_count=tls_unique_ja4_count
            )
            feature_vectors.append(fv)
            
        return feature_vectors

    def evict_old_state(self, cutoff_ts: float) -> None:
        """Evicts flows and history older than cutoff_ts to maintain constant memory."""
        self.conn.execute("DELETE FROM flows WHERE ts < ?", (cutoff_ts,))
        
        for src_ip in list(self._flow_timestamps.keys()):
            new_ts = []
            new_ports = []
            new_ips = []
            for i, t in enumerate(self._flow_timestamps[src_ip]):
                if t >= cutoff_ts:
                    new_ts.append(t)
                    if i < len(self._dst_ports[src_ip]):
                        new_ports.append(self._dst_ports[src_ip][i])
                    if i < len(self._dst_ips[src_ip]):
                        new_ips.append(self._dst_ips[src_ip][i])
                        
            if new_ts:
                self._flow_timestamps[src_ip] = new_ts
                self._dst_ports[src_ip] = new_ports
                self._dst_ips[src_ip] = new_ips
            else:
                self._flow_timestamps.pop(src_ip, None)
                self._dst_ports.pop(src_ip, None)
                self._dst_ips.pop(src_ip, None)
                self._dns_queries.pop(src_ip, None)
                self._ja4_hashes.pop(src_ip, None)
                self._ewma_rates.pop(src_ip, None)
                self._last_flow_ts.pop(src_ip, None)
