import json
import time
import sys
import yaml
from confluent_kafka import Producer

def load_config():
    with open("config/config.yaml") as f:
        return yaml.safe_load(f)

def produce_logs(log_file):
    config = load_config()
    broker = config['kafka']['broker']
    topic = config['kafka']['topic']
    
    p = Producer({'bootstrap.servers': broker})
    
    print(f"Publishing {log_file} to {topic} at {broker}...")
    with open(log_file, 'r') as f:
        for line in f:
            if line.strip():
                try:
                    json.loads(line)
                    p.produce(topic, line.encode('utf-8'))
                except Exception:
                    pass
            time.sleep(0.01) # Simulate real-time stream 
            
    p.flush()
    print("Done producing.")

if __name__ == '__main__':
    produce_logs(sys.argv[1])
