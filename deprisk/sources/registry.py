"""
DepRisk Registry Data Sources
"""
import json
import urllib.request
import urllib.error
from typing import Dict, Any, Optional
from deprisk.cache import Cache

def get_pypi_metadata(package_name: str, cache: Cache) -> Optional[Dict[str, Any]]:
    """Fetch metadata from PyPI."""
    cache_key = package_name
    cached = cache.get("pypi", cache_key)
    if cached is not None:
        return cached
        
    url = f"https://pypi.org/pypi/{package_name}/json"
    req = urllib.request.Request(url, headers={"User-Agent": "DepRisk/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())
            cache.set("pypi", cache_key, data)
            return data
    except (urllib.error.URLError, json.JSONDecodeError):
        return None

def get_npm_metadata(package_name: str, cache: Cache) -> Optional[Dict[str, Any]]:
    """Fetch metadata from npm registry."""
    cache_key = package_name
    cached = cache.get("npm", cache_key)
    if cached is not None:
        return cached
        
    url = f"https://registry.npmjs.org/{package_name}"
    req = urllib.request.Request(url, headers={"User-Agent": "DepRisk/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())
            cache.set("npm", cache_key, data)
            return data
    except (urllib.error.URLError, json.JSONDecodeError):
        return None
