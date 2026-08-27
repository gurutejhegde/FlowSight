# NullTrace

NullTrace is a passive network threat-monitoring system designed for environments where traffic can be observed through a one-way network mirror or exported PCAP/flow feed.

## Real-world Use Case
Perfect for Smart India Hackathon 2026. Designed for SCADA/ICS or highly sensitive enclaves that forbid active scanning, MITM, or payload decryption.

## Read-only Security Model
This system strictly adheres to read-only capabilities:
- Does NOT send packets to monitored hosts.
- Does NOT decrypt TLS payloads.
- Operates entirely on PCAPs or mirrored switch ports via Zeek.

## Demo Instructions
1. Start infrastructure: `docker compose up --build -d`
2. Reset state: `bash demo/reset.sh`
3. Run benign baseline: `bash demo/run_benign.sh`
4. Run attack: `bash demo/run_recon.sh`

## Detection Methodology
We use hybrid score fusion combining deterministic rules (elevated fan-out, high short-lived ratio) and online anomaly detection (River HalfSpaceTrees).
