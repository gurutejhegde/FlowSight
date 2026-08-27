import sqlite3
import json
import uuid
from typing import Dict, Any
import os

class AlertStore:
    def __init__(self, db_path="/app/alerts.db"):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self):
        self.conn.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                timestamp REAL,
                flow_id TEXT,
                threat_class TEXT,
                source TEXT,
                destination TEXT,
                protocol TEXT,
                confidence REAL,
                severity TEXT,
                evidence TEXT,
                detection_method TEXT,
                feature_snapshot TEXT
            )
        ''')
        self.conn.commit()

    def save_alert(self, alert: Dict[str, Any]):
        if 'alert_id' not in alert:
            alert['alert_id'] = str(uuid.uuid4())
            
        self.conn.execute('''
            INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            alert['alert_id'], alert['timestamp'], alert.get('flow_id', ''),
            alert['threat_class'], alert['source'], alert.get('destination', ''),
            alert.get('protocol', ''), alert['confidence'], alert['severity'],
            json.dumps(alert.get('evidence', [])), json.dumps(alert.get('detection_method', [])),
            json.dumps(alert.get('feature_snapshot', {}))
        ))
        self.conn.commit()

    def get_alerts(self, limit=100):
        cur = self.conn.execute('SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?', (limit,))
        return [dict(row) for row in cur.fetchall()]
        
    def clear(self):
        self.conn.execute('DELETE FROM alerts')
        self.conn.commit()
