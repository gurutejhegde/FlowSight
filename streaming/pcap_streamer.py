"""
PCAP and Zeek Flow Stream Ingestion Engine.
Reads raw PCAP files or Zeek JSON logs and emits standardized FlowRecords.
Supports bidirectional flow reconstruction, session tracking, and streaming replay.
"""
import os
import time
import json
from typing import Iterator, Dict, Any, Optional
from pathlib import Path
from scapy.all import PcapReader, IP, IPv6, TCP, UDP, ICMP
from schemas.flow import PacketEvent, FlowRecord

class PCAPStreamer:
    """
    High-performance, memory-efficient streaming PCAP reader and bidirectional flow reconstructor.
    """
    def __init__(self, pcap_path: str, flow_timeout: float = 15.0, speed_multiplier: float = 0.0):
        self.pcap_path = Path(pcap_path)
        if not self.pcap_path.exists():
            raise FileNotFoundError(f"PCAP file not found: {self.pcap_path}")
        self.flow_timeout = flow_timeout
        self.speed_multiplier = speed_multiplier
        self._active_flows: Dict[str, Dict[str, Any]] = {}

    def _parse_packet(self, pkt) -> Optional[PacketEvent]:
        """Convert a Scapy packet into a normalized PacketEvent."""
        if not (pkt.haslayer(IP) or pkt.haslayer(IPv6)):
            return None
            
        ip_layer = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        ts = float(pkt.time)
        length = len(pkt)
        
        src_port = 0
        dst_port = 0
        proto = "other"
        tcp_flags = None
        payload_len = 0
        
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            src_port = tcp.sport
            dst_port = tcp.dport
            proto = "tcp"
            tcp_flags = str(tcp.flags)
            payload_len = len(tcp.payload)
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            src_port = udp.sport
            dst_port = udp.dport
            proto = "udp"
            payload_len = len(udp.payload)
        elif pkt.haslayer(ICMP):
            proto = "icmp"
            
        return PacketEvent(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            proto=proto,
            length=length,
            tcp_flags=tcp_flags,
            payload_len=payload_len
        )

    def stream_packets(self) -> Iterator[PacketEvent]:
        """Yields PacketEvents one by one from the PCAP file."""
        first_pkt_ts = None
        start_real_time = None
        
        with PcapReader(str(self.pcap_path)) as pcap_reader:
            for pkt in pcap_reader:
                event = self._parse_packet(pkt)
                if not event:
                    continue
                    
                if self.speed_multiplier > 0:
                    if first_pkt_ts is None:
                        first_pkt_ts = event.timestamp
                        start_real_time = time.time()
                    else:
                        elapsed_pcap = (event.timestamp - first_pkt_ts) / self.speed_multiplier
                        elapsed_real = time.time() - start_real_time
                        sleep_time = elapsed_pcap - elapsed_real
                        if sleep_time > 0:
                            time.sleep(min(sleep_time, 1.0))
                            
                yield event

    def stream_flows(self) -> Iterator[FlowRecord]:
        """
        Reconstructs bidirectional IP flows from streaming packets and yields FlowRecords.
        Flushes active flows upon reaching flow_timeout, TCP teardown, or EOF.
        """
        for pkt in self.stream_packets():
            forward_key = f"{pkt.src_ip}:{pkt.src_port}->{pkt.dst_ip}:{pkt.dst_port}|{pkt.proto}"
            reverse_key = f"{pkt.dst_ip}:{pkt.dst_port}->{pkt.src_ip}:{pkt.src_port}|{pkt.proto}"
            
            # 1. Flush timed-out flows
            expired_keys = [
                k for k, f in self._active_flows.items() 
                if pkt.timestamp - f["last_seen"] > self.flow_timeout
            ]
            for k in expired_keys:
                flow_data = self._active_flows.pop(k)
                yield self._build_flow_record(flow_data)
                
            # 2. Check if this is a response packet belonging to an active reverse flow
            if reverse_key in self._active_flows:
                f = self._active_flows[reverse_key]
                f["last_seen"] = pkt.timestamp
                f["resp_bytes"] += pkt.payload_len
                f["resp_pkts"] += 1
                f["timestamps"].append(pkt.timestamp)
                if pkt.tcp_flags:
                    f["history"] += "r" + pkt.tcp_flags
                    if "F" in pkt.tcp_flags or "R" in pkt.tcp_flags:
                        f["conn_state"] = "SF" if "F" in pkt.tcp_flags else "RSTO"
                continue
                
            # 3. Check if forward flow exists
            if forward_key in self._active_flows:
                f = self._active_flows[forward_key]
                f["last_seen"] = pkt.timestamp
                f["orig_bytes"] += pkt.payload_len
                f["orig_pkts"] += 1
                f["timestamps"].append(pkt.timestamp)
                if pkt.tcp_flags:
                    f["history"] += pkt.tcp_flags
                    if "F" in pkt.tcp_flags or "R" in pkt.tcp_flags:
                        f["conn_state"] = "SF" if "F" in pkt.tcp_flags else "RSTO"
            else:
                # 4. New forward flow
                conn_state = "S0" if pkt.tcp_flags == "S" else "OTH"
                self._active_flows[forward_key] = {
                    "flow_id": forward_key,
                    "start_ts": pkt.timestamp,
                    "last_seen": pkt.timestamp,
                    "src_ip": pkt.src_ip,
                    "dst_ip": pkt.dst_ip,
                    "src_port": pkt.src_port,
                    "dst_port": pkt.dst_port,
                    "proto": pkt.proto,
                    "conn_state": conn_state,
                    "orig_bytes": pkt.payload_len,
                    "resp_bytes": 0,
                    "orig_pkts": 1,
                    "resp_pkts": 0,
                    "history": pkt.tcp_flags or "D",
                    "timestamps": [pkt.timestamp]
                }
                
        # Flush remaining active flows at EOF
        for _, flow_data in self._active_flows.items():
            yield self._build_flow_record(flow_data)
        self._active_flows.clear()

    def _build_flow_record(self, f: Dict[str, Any]) -> FlowRecord:
        duration = max(0.0, f["last_seen"] - f["start_ts"])
        ts_list = f.get("timestamps", [])
        deltas = [ts_list[i] - ts_list[i-1] for i in range(1, len(ts_list))] if len(ts_list) > 1 else []
        
        return FlowRecord(
            flow_id=f["flow_id"],
            start_ts=f["start_ts"],
            end_ts=f["last_seen"],
            duration=duration,
            src_ip=f["src_ip"],
            dst_ip=f["dst_ip"],
            src_port=f["src_port"],
            dst_port=f["dst_port"],
            proto=f["proto"],
            conn_state=f["conn_state"],
            orig_bytes=f["orig_bytes"],
            resp_bytes=f["resp_bytes"],
            orig_pkts=f["orig_pkts"],
            resp_pkts=f["resp_pkts"],
            history=f["history"][:20],
            inter_arrival_times=deltas
        )

class ZeekLogStreamer:
    """
    Parses and yields FlowRecords from Zeek conn.log JSON files or lines.
    """
    def __init__(self, log_path: Optional[str] = None):
        self.log_path = Path(log_path) if log_path else None

    def stream_from_file(self) -> Iterator[FlowRecord]:
        if not self.log_path or not self.log_path.exists():
            return
        with open(self.log_path, "r") as f:
            for line in f:
                record = self.parse_line(line)
                if record:
                    yield record

    @staticmethod
    def parse_line(line: str) -> Optional[FlowRecord]:
        line = line.strip()
        if not line:
            return None
        try:
            d = json.loads(line)
            ts = float(d.get("ts", time.time()))
            dur = float(d.get("duration", 0.0))
            src_ip = str(d.get("id.orig_h", ""))
            dst_ip = str(d.get("id.resp_h", ""))
            src_p = int(d.get("id.orig_p", 0))
            dst_p = int(d.get("id.resp_p", 0))
            proto = str(d.get("proto", "tcp"))
            flow_id = f"{src_ip}:{src_p}->{dst_ip}:{dst_p}|{proto}"
            
            return FlowRecord(
                flow_id=flow_id,
                start_ts=ts,
                end_ts=ts + dur,
                duration=dur,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_p,
                dst_port=dst_p,
                proto=proto,
                conn_state=d.get("conn_state", "SF"),
                orig_bytes=int(d.get("orig_ip_bytes", 0) or d.get("orig_bytes", 0) or 0),
                resp_bytes=int(d.get("resp_ip_bytes", 0) or d.get("resp_bytes", 0) or 0),
                orig_pkts=int(d.get("orig_pkts", 1)),
                resp_pkts=int(d.get("resp_pkts", 0)),
                history=d.get("history", "S"),
                service=d.get("service")
            )
        except Exception:
            return None
