#!/bin/bash
echo "=== Running Reconnaissance Demo ==="
mkdir -p logs/zeek
# Run zeek inside the running container
docker compose exec zeek zeek -r data/reconnaissance/recon.pcap zeek/local.zeek
mv conn.log logs/zeek/ 2>/dev/null || true
rm *.log 2>/dev/null || true
# Publish to Redpanda via processor container
docker compose exec processor python3 ingestion/producer.py logs/zeek/conn.log
echo "=== Recon Demo Complete ==="
