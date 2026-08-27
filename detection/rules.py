def evaluate_recon_rules(features, config):
    score = 0.0
    evidence = []
    t = config['thresholds']
    
    if features['unique_dst_ports'] > t['unique_dst_ports']:
        score += 0.5
        evidence.append(f"High unique destination ports: {features['unique_dst_ports']} > {t['unique_dst_ports']}")
        
    if features['short_lived_ratio'] > t['short_lived_ratio']:
        score += 0.5
        evidence.append(f"High short-lived connection ratio: {features['short_lived_ratio']:.2f} > {t['short_lived_ratio']}")
        
    return min(1.0, score), evidence
