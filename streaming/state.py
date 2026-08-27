import duckdb

class StateManager:
    def __init__(self):
        self.conn = duckdb.connect(':memory:')
        self.conn.execute('''
            CREATE TABLE events (
                ts DOUBLE,
                src_ip VARCHAR,
                dst_ip VARCHAR,
                dst_port INTEGER,
                duration DOUBLE,
                state VARCHAR,
                protocol VARCHAR
            )
        ''')

    def insert_event(self, ts, src_ip, dst_ip, dst_port, duration, state, proto):
        self.conn.execute(
            'INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?)',
            (ts, src_ip, dst_ip, dst_port, duration, state, proto)
        )
        
    def get_window_features(self, current_ts, window_size=30):
        query = '''
            SELECT 
                src_ip,
                COUNT(*) as conn_count,
                COUNT(DISTINCT dst_ip) as unique_dst_hosts,
                COUNT(DISTINCT dst_port) as unique_dst_ports,
                AVG(duration) as avg_duration,
                SUM(CASE WHEN duration < 0.1 THEN 1 ELSE 0 END)::DOUBLE / COUNT(*) as short_lived_ratio
            FROM events
            WHERE ts >= ? - ? AND ts <= ?
            GROUP BY src_ip
        '''
        return self.conn.execute(query, (current_ts, window_size, current_ts)).fetchdf()
        
    def clear_old_data(self, cutoff_ts):
        self.conn.execute('DELETE FROM events WHERE ts < ?', (cutoff_ts,))
