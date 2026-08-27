"""
Information-theoretic entropy calculation utilities.
"""
import math
from typing import Sequence, Any
from collections import Counter

def calculate_shannon_entropy(data: Sequence[Any]) -> float:
    """
    Computes Shannon entropy (base 2) for any sequence of symbols or values.
    H(X) = - sum(p(x) * log2(p(x)))
    Returns 0.0 for empty or single-unique-value sequences.
    """
    if not data:
        return 0.0
    
    length = len(data)
    if length <= 1:
        return 0.0
        
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p_x = count / length
        if p_x > 0:
            entropy -= p_x * math.log2(p_x)
            
    return entropy

def calculate_normalized_entropy(data: Sequence[Any]) -> float:
    """
    Computes Shannon entropy normalized by log2(N) so output is in [0.0, 1.0].
    """
    if not data or len(data) <= 1:
        return 0.0
    raw_entropy = calculate_shannon_entropy(data)
    max_entropy = math.log2(len(data))
    return raw_entropy / max_entropy if max_entropy > 0 else 0.0
