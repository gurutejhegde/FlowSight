"""
Timing, jitter, and periodicity analysis for flow streams and beacon detection.
"""
import math
from typing import List, Tuple

def compute_inter_arrival_stats(timestamps: List[float]) -> Tuple[float, float, float, float]:
    """
    Computes inter-arrival time statistics from a sequence of event timestamps.
    Returns:
        (mean, std_dev, jitter_cv, periodicity_score)
        
    - mean: average delta between consecutive events
    - std_dev: standard deviation of deltas
    - jitter_cv: Coefficient of Variation (std_dev / mean) - 0.0 indicates perfect regularity
    - periodicity_score: Normalized regularity score [0.0, 1.0] where 1.0 = strict periodic C2 beacon
    """
    if len(timestamps) < 3:
        return 0.0, 0.0, 0.0, 0.0
        
    sorted_ts = sorted(timestamps)
    deltas = [sorted_ts[i] - sorted_ts[i-1] for i in range(1, len(sorted_ts))]
    
    # Filter out exact zero deltas (burst packets in same microsecond)
    positive_deltas = [d for d in deltas if d > 1e-6]
    if len(positive_deltas) < 2:
        return 0.0, 0.0, 0.0, 0.0
        
    mean = sum(positive_deltas) / len(positive_deltas)
    if mean == 0.0:
        return 0.0, 0.0, 0.0, 0.0
        
    variance = sum((d - mean) ** 2 for d in positive_deltas) / (len(positive_deltas) - 1)
    std_dev = math.sqrt(variance)
    
    # Coefficient of Variation (CV) = std_dev / mean
    jitter_cv = std_dev / mean
    
    # Periodicity score: High when jitter is low (e.g. CV < 0.15 indicates strong beacon)
    # Using an exponential decay function on CV: score = exp(-3.0 * CV)
    periodicity_score = math.exp(-3.0 * jitter_cv)
    periodicity_score = max(0.0, min(1.0, periodicity_score))
    
    return mean, std_dev, jitter_cv, periodicity_score
