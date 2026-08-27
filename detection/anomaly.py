from river import anomaly

class AnomalyDetector:
    def __init__(self):
        self.hst = anomaly.HalfSpaceTrees(n_trees=25, height=10, window_size=200)
        
    def score_and_learn(self, features):
        x = {
            'conn_count': float(features['conn_count']),
            'unique_dst_ports': float(features['unique_dst_ports']),
            'short_lived_ratio': float(features['short_lived_ratio'] or 0.0)
        }
        score = self.hst.score_one(x)
        self.hst.learn_one(x)
        return score
