def fuse_scores(rule_score, anomaly_score, config):
    rw = config['rule_weight']
    aw = config['anomaly_weight']
    return (rule_score * rw) + (anomaly_score * aw)
    
def get_severity(confidence):
    if confidence < 0.3: return "low"
    if confidence < 0.6: return "medium"
    if confidence < 0.8: return "high"
    return "critical"
