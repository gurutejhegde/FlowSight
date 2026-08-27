#!/usr/bin/env python3
"""
NullTrace Feature Extractor
Streaming multi-log feature extraction for Zeek JSON telemetry (conn.log, dns.log, ssl.log).
Merges multi-protocol event streams by timestamp, maintains sliding windows, and emits rich feature rows.
"""
from __future__ import annotations
import argparse, heapq, json, math, statistics, sys
from collections import Counter, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, Iterator, List, Optional, Tuple

try:
    from datasketch import HyperLogLog
except ImportError:
    HyperLogLog = None

FAILED = {"S0","REJ","RSTO","RSTR","RSTOS0","RSTRH","OTH"}
MISSING = {None,"","-"}

@dataclass(slots=True)
class Event:
    ts: float
    kind: str
    record: Dict[str, Any]
    src: str

def s(v: Any) -> str:
    return "" if v in MISSING else str(v)

def f(v: Any, default=0.0) -> float:
    if v in MISSING: return default
    try: return float(v)
    except (TypeError, ValueError): return default

def entropy(values: List[str]) -> float:
    if not values: return 0.0
    c, n = Counter(values), len(values)
    return -sum((x/n)*math.log2(x/n) for x in c.values() if x > 0)

def norm_entropy(values: List[str]) -> float:
    u = len(set(values))
    return 0.0 if u <= 1 else entropy(values) / math.log2(u)

def stats(v: List[float]):
    if not v: return 0.0, 0.0, 0.0
    return statistics.fmean(v), (statistics.pstdev(v) if len(v)>1 else 0.0), max(v)

def cv(v: List[float]) -> float:
    if len(v)<2: return 0.0
    m=statistics.fmean(v)
    return 0.0 if m<=0 else statistics.pstdev(v)/m

def periodicity(v: List[float]) -> float:
    return 0.0 if len(v)<3 else 1.0/(1.0+cv(v))

def distinct(values: List[str]) -> int:
    if HyperLogLog is None: return len(set(values))
    h=HyperLogLog(p=12)
    for v in set(x for x in values if x): h.update(v.encode())
    return int(round(h.count()))

def top_share(values: List[str]) -> float:
    return 0.0 if not values else max(Counter(values).values())/len(values)

def parse(line: str) -> Optional[Dict[str,Any]]:
    line=line.strip()
    if not line or line.startswith('#'): return None
    try: x=json.loads(line)
    except json.JSONDecodeError: return None
    return x if isinstance(x,dict) else None

def iter_file(path: Optional[str], kind: str) -> Iterator[Event]:
    if not path: return
    with open(path,encoding='utf-8',errors='replace') as fh:
        for line in fh:
            r=parse(line)
            if r is None: continue
            ts=f(r.get('ts'))
            src=s(r.get('id.orig_h'))
            if ts<=0 or not src: continue
            yield Event(ts,kind,r,src)

def merge(paths: Dict[str,Optional[str]]) -> Iterator[Event]:
    streams=[]; heap=[]
    for kind,path in paths.items():
        if path:
            it=iter_file(path,kind); streams.append(it)
            try: e=next(it)
            except StopIteration: continue
            idx=len(streams)-1
            heapq.heappush(heap,(e.ts,idx,e))
    while heap:
        _,idx,e=heapq.heappop(heap); yield e
        it=streams[idx]
        try: n=next(it)
        except StopIteration: continue
        heapq.heappush(heap,(n.ts,idx,n))

def feature_row(active: List[Event], src: str, start: float, end: float, label: Optional[str] = None) -> Dict[str, Any]:
    con=[e for e in active if e.src==src and e.kind=='conn']
    dns=[e for e in active if e.src==src and e.kind=='dns']
    ssl=[e for e in active if e.src==src and e.kind=='ssl']
    dsth=[]; dstp=[]; dur=[]; out=[]; inn=[]; times=[]; failed=short=0
    for e in con:
        r=e.record; h=s(r.get('id.resp_h')); p=s(r.get('id.resp_p'))
        if h: dsth.append(h)
        if p: dstp.append(p)
        d=max(0.0,f(r.get('duration'))); dur.append(d); times.append(e.ts)
        out.append(max(0.0,f(r.get('orig_bytes') or r.get('orig_ip_bytes')))); inn.append(max(0.0,f(r.get('resp_bytes') or r.get('resp_ip_bytes'))))
        short += d<=1.0; failed += s(r.get('conn_state')) in FAILED
    iat=[b-a for a,b in zip(times,times[1:]) if b>=a]
    q=[]; qt=[]; ja4=[]; ja3=[]; sni=[]; vers=[]
    for e in dns:
        r=e.record; q0=s(r.get('query')).rstrip('.').lower()
        if q0: q.append(q0)
        qtype=s(r.get('qtype_name')) or s(r.get('qtype'))
        if qtype: qt.append(qtype)
    for e in ssl:
        r=e.record
        for k,arr in [('ja4',ja4),('ja3',ja3),('server_name',sni),('version',vers)]:
            z=s(r.get(k));
            if z: arr.append(z)
    total=max(end-start,1e-9); m_d,sd_d,mx_d=stats(dur); m_o,sd_o,mx_o=stats(out); m_i,sd_i,mx_i=stats(inn); m_t,sd_t,mx_t=stats(iat)
    qs=''.join(q)
    row={
      'window_start':start,'window_end':end,'window_seconds':total,'src_ip':src,
      'conn_count':len(con),'connection_rate':len(con)/total,
      'bytes_out':sum(out),'bytes_in':sum(inn),'bytes_total':sum(out)+sum(inn),
      'direction_ratio_out_in':(sum(out)+1)/(sum(inn)+1),
      'duration_mean':m_d,'duration_std':sd_d,'duration_max':mx_d,
      'short_lived_ratio':short/len(con) if con else 0.0,
      'failed_connection_ratio':failed/len(con) if con else 0.0,
      'unique_destination_hosts':distinct(dsth),'unique_destination_ports':distinct(dstp),
      'destination_host_entropy':entropy(dsth),'destination_host_entropy_norm':norm_entropy(dsth),
      'destination_port_entropy':entropy(dstp),'destination_port_entropy_norm':norm_entropy(dstp),
      'destination_host_concentration':top_share(dsth),'destination_port_concentration':top_share(dstp),
      'inter_arrival_mean':m_t,'inter_arrival_std':sd_t,'inter_arrival_max':mx_t,
      'inter_arrival_cv':cv(iat),'periodicity_score':periodicity(iat),
      'orig_bytes_mean':m_o,'orig_bytes_std':sd_o,'orig_bytes_max':mx_o,
      'resp_bytes_mean':m_i,'resp_bytes_std':sd_i,'resp_bytes_max':mx_i,
      'dns_query_count':len(dns),'dns_unique_query_count':len(set(q)),
      'dns_avg_query_length':statistics.fmean(map(len,q)) if q else 0.0,
      'dns_max_query_length':max(map(len,q),default=0),
      'dns_query_char_entropy':entropy(list(qs)),'dns_query_bigram_entropy':entropy([qs[i:i+2] for i in range(len(qs)-1)]),
      'dns_digit_ratio':(sum(c.isdigit() for c in qs)/len(qs)) if qs else 0.0,'dns_qtype_entropy':entropy(qt),
      'tls_session_count':len(ssl),'tls_unique_ja4_count':len(set(ja4)),'tls_unique_ja3_count':len(set(ja3)),
      'tls_sni_count':len(sni),'tls_unique_sni_count':len(set(sni)),'tls_version_entropy':entropy(vers),
      'event_count':len(active),'conn_event_count':len(con),'dns_event_count':len(dns),'ssl_event_count':len(ssl)
    }
    if label is not None: row['label']=label
    return row

def main():
    p=argparse.ArgumentParser(description="NullTrace Streaming Feature Extractor for Zeek Telemetry")
    p.add_argument('--conn', help="Path to Zeek conn.log JSON file")
    p.add_argument('--dns', help="Path to Zeek dns.log JSON file")
    p.add_argument('--ssl', help="Path to Zeek ssl.log JSON file")
    p.add_argument('--window',type=float,default=30.0, help="Sliding window size in seconds")
    p.add_argument('--step',type=float,default=5.0, help="Slide step in seconds")
    p.add_argument('--output',default='-', help="Output JSONL file or '-' for stdout")
    p.add_argument('--label', help="Optional label for supervised training/evaluation")
    a=p.parse_args()
    
    if not any((a.conn,a.dns,a.ssl)): p.error('Provide at least one of --conn, --dns, --ssl')
    if a.window<=0 or a.step<=0 or a.step>a.window: p.error('Require window>0, step>0 and step<=window')
    out=sys.stdout; close=False
    if a.output!='-': out=open(a.output,'w',encoding='utf-8'); close=True
    events: Deque[Event]=deque(); next_emit=None; last_ts=None
    try:
        for e in merge({'conn':a.conn,'dns':a.dns,'ssl':a.ssl}):
            last_ts=e.ts
            if next_emit is None: next_emit=math.floor(e.ts/a.step)*a.step
            events.append(e)
            while e.ts>=next_emit:
                start=next_emit-a.window; end=next_emit
                active=[x for x in events if start<=x.ts<=end]
                for src in sorted({x.src for x in active}):
                    out.write(json.dumps(feature_row(active,src,start,end,a.label),separators=(',',':'))+'\n')
                next_emit += a.step
            cutoff=next_emit-a.window-a.step
            while events and events[0].ts<cutoff: events.popleft()

        # Flush one final complete snapshot at/after the last observed timestamp.
        if last_ts is not None and next_emit is not None:
            while next_emit <= last_ts + a.step:
                start=next_emit-a.window; end=next_emit
                active=[x for x in events if start<=x.ts<=end]
                for src in sorted({x.src for x in active}):
                    out.write(json.dumps(feature_row(active,src,start,end,a.label),separators=(',',':'))+'\n')
                next_emit += a.step
    finally:
        if close: out.close()

if __name__=='__main__':
    main()
