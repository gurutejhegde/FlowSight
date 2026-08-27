"""
Streaming sketch data structures for high-speed cardinality estimation.
"""
from datasketch import HyperLogLog
from typing import Any

class StreamingDistinctCounter:
    """
    Constant-memory HyperLogLog distinct counter for massive streaming packet flows.
    """
    def __init__(self, precision: int = 12):
        self.precision = precision
        self.hll = HyperLogLog(p=precision)
        self._count_cache: int = 0
        self._dirty: bool = False
        
    def add(self, item: Any) -> None:
        """Add an item (string, int, IP) to the sketch."""
        val_str = str(item).encode("utf-8")
        self.hll.update(val_str)
        self._dirty = True
        
    def count(self) -> int:
        """Estimate current distinct elements."""
        if self._dirty:
            self._count_cache = int(self.hll.count())
            self._dirty = False
        return self._count_cache

    def clear(self) -> None:
        """Reset the sketch."""
        self.hll = HyperLogLog(p=self.precision)
        self._count_cache = 0
        self._dirty = False
