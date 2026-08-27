"""
FlowSight - Streaming Log Consumer and Pipeline Processor
NullTrace | SIH26145
Consumes network flow logs from Kafka/Redpanda, extracts streaming window features,
and executes Tri-Engine Score Fusion to generate explainable alerts in real time.
"""
import json
import time
import yaml
import logging
from confluent_kafka import Consumer
from schemas.flow import FlowRecord
from features.extractor import StreamingFeatureExtractor
from detection.pipeline import FlowSightPipeline
from storage.alerts import AlertStore

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

def main():
    with open("config/config.yaml") as f:
        config = yaml.safe_load(f)
        
    c = Consumer({
        'bootstrap.servers': config['kafka']['broker'],
        'group.id': 'nulltrace-group',
        'auto.offset.reset': 'earliest'
    })
    
    c.subscribe([config['kafka']['topic']])
    
    window_length = float(config.get('windowing', {}).get('length_seconds', 30.0))
    slide = float(config.get('windowing', {}).get('slide_seconds', 5.0))
    
    extractor = StreamingFeatureExtractor(window_size=window_length, slide_size=slide)
    pipeline = FlowSightPipeline(confidence_threshold=60.0)
    alert_store = AlertStore()
    
    last_eval_time = 0.0
    logging.info("FlowSight Tri-Engine Consumer started...")
    
    def evaluate_and_alert(eval_ts: float):
        vectors = extractor.extract_features(eval_ts)
        for fv in vectors:
            alert = pipeline.process_feature_vector(fv)
            if alert.alert_triggered:
                alert_id = alert_store.save_alert_record(alert, source_ip=fv.src_ip)
                logging.warning(
                    f"🚨 ALERT [{alert.severity}] {alert.threat_class} from {fv.src_ip} "
                    f"(Confidence: {alert.confidence_score}%, ID: {alert_id[:8]})"
                )
            else:
                logging.info(f"✅ Suppressed normal flow for {fv.src_ip} ({alert.threat_class}, Conf: {alert.confidence_score}%)")
        extractor.evict_old_state(eval_ts - window_length)

    try:
        while True:
            msg = c.poll(1.0)
            if msg is None:
                # Flush and evaluate on stream pause/timeout
                if last_eval_time != 0.0:
                    evaluate_and_alert(last_eval_time + window_length)
                    last_eval_time = 0.0
                continue
                
            if msg.error():
                continue
            
            try:
                event = json.loads(msg.value().decode('utf-8'))
            except Exception:
                continue
                
            ts = float(event.get('ts', time.time()))
            dur = float(event.get('duration', 0.0))
            src_ip = str(event.get('id.orig_h', ''))
            dst_ip = str(event.get('id.resp_h', ''))
            src_port = int(event.get('id.orig_p', 0))
            dst_port = int(event.get('id.resp_p', 0))
            proto = str(event.get('proto', 'tcp'))
            
            if not src_ip:
                continue
                
            flow = FlowRecord(
                flow_id=f"{src_ip}:{src_port}->{dst_ip}:{dst_port}|{proto}",
                start_ts=ts,
                end_ts=ts + dur,
                duration=dur,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                proto=proto,
                conn_state=str(event.get('conn_state', 'SF')),
                orig_bytes=int(event.get('orig_ip_bytes', 0) or event.get('orig_bytes', 0) or 0),
                resp_bytes=int(event.get('resp_ip_bytes', 0) or event.get('resp_bytes', 0) or 0),
                orig_pkts=int(event.get('orig_pkts', 1)),
                resp_pkts=int(event.get('resp_pkts', 0)),
                history=str(event.get('history', 'S'))
            )
            
            extractor.ingest_flow(flow)
            
            if last_eval_time == 0.0:
                last_eval_time = ts
                
            if (ts - last_eval_time) >= slide:
                evaluate_and_alert(ts)
                last_eval_time = ts

    except KeyboardInterrupt:
        pass
    finally:
        c.close()

if __name__ == '__main__':
    main()
