import json
import time
import yaml
import logging
from confluent_kafka import Consumer
from streaming.state import StateManager
from detection.rules import evaluate_recon_rules
from detection.anomaly import AnomalyDetector
from detection.fusion import fuse_scores, get_severity
from storage.alerts import AlertStore

logging.basicConfig(level=logging.INFO)

def main():
    with open("config/config.yaml") as f:
        config = yaml.safe_load(f)
        
    c = Consumer({
        'bootstrap.servers': config['kafka']['broker'],
        'group.id': 'nulltrace-group',
        'auto.offset.reset': 'earliest'
    })
    
    c.subscribe([config['kafka']['topic']])
    
    state = StateManager()
    anomaly_detector = AnomalyDetector()
    alert_store = AlertStore()
    
    window_length = config['windowing']['length_seconds']
    slide = config['windowing']['slide_seconds']
    
    last_eval_time = 0
    
    logging.info("Consumer started...")
    try:
        while True:
            msg = c.poll(1.0)
            if msg is None: continue
            if msg.error(): continue
            
            try:
                event = json.loads(msg.value().decode('utf-8'))
            except:
                continue
                
            ts = event.get('ts')
            if not ts: continue
            
            state.insert_event(
                ts=ts,
                src_ip=event.get('id.orig_h'),
                dst_ip=event.get('id.resp_h'),
                dst_port=event.get('id.resp_p'),
                duration=event.get('duration', 0.0),
                state=event.get('conn_state', ''),
                proto=event.get('proto', '')
            )
            
            if last_eval_time == 0:
                last_eval_time = ts
                
            if ts - last_eval_time >= slide:
                df = state.get_window_features(ts, window_length)
                for _, row in df.iterrows():
                    src_ip = row['src_ip']
                    features = row.to_dict()
                    
                    rule_score, evidence = evaluate_recon_rules(features, config['detection']['reconnaissance'])
                    anom_score = anomaly_detector.score_and_learn(features)
                    
                    confidence = fuse_scores(rule_score, anom_score, config['detection']['reconnaissance'])
                    
                    if confidence > 0.5:
                        alert = {
                            "timestamp": ts,
                            "threat_class": "reconnaissance",
                            "source": src_ip,
                            "confidence": confidence,
                            "severity": get_severity(confidence),
                            "evidence": evidence,
                            "feature_snapshot": features
                        }
                        alert_store.save_alert(alert)
                        logging.warning(f"ALERT: Reconnaissance from {src_ip} with confidence {confidence:.2f}")
                        
                state.clear_old_data(ts - window_length)
                last_eval_time = ts

    except KeyboardInterrupt:
        pass
    finally:
        c.close()

if __name__ == '__main__':
    main()
