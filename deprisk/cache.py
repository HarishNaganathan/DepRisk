"""
DepRisk Cache Module
"""
import json
import os
import time
import hashlib
from typing import Optional, Any, Dict

CACHE_FILE = ".deprisk_cache.json"
CACHE_TTL = 86400  # 24 hours in seconds

class Cache:
    def __init__(self, cache_file: str = CACHE_FILE, ttl: int = CACHE_TTL, disabled: bool = False):
        self.cache_file = cache_file
        self.ttl = ttl
        self.disabled = disabled
        self.data: Dict[str, Dict[str, Any]] = self._load()

    def _load(self) -> Dict[str, Dict[str, Any]]:
        if self.disabled or not os.path.exists(self.cache_file):
            return {}
        try:
            with open(self.cache_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            return {}

    def _save(self):
        if self.disabled:
            return
        try:
            with open(self.cache_file, "w", encoding="utf-8") as f:
                json.dump(self.data, f)
        except IOError:
            pass

    def _make_key(self, namespace: str, key: str) -> str:
        return f"{namespace}:{hashlib.md5(key.encode()).hexdigest()}"

    def get(self, namespace: str, key: str) -> Optional[Any]:
        if self.disabled:
            return None
        full_key = self._make_key(namespace, key)
        entry = self.data.get(full_key)
        if not entry:
            return None
        
        if time.time() - entry["timestamp"] > self.ttl:
            del self.data[full_key]
            self._save()
            return None
            
        return entry["payload"]

    def set(self, namespace: str, key: str, payload: Any):
        if self.disabled:
            return
        full_key = self._make_key(namespace, key)
        self.data[full_key] = {
            "timestamp": time.time(),
            "payload": payload
        }
        self._save()
