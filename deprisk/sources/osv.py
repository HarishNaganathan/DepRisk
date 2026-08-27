"""
DepRisk OSV Data Source
"""
import json
import urllib.request
import urllib.error
from typing import Dict, Any, List
from deprisk.cache import Cache

OSV_API_URL = "https://api.osv.dev/v1/query"

def check_vulnerabilities(ecosystem: str, package_name: str, version: str, cache: Cache) -> List[Dict[str, Any]]:
    """
    Query OSV for known vulnerabilities.
    Ecosystem must be 'npm' or 'PyPI' for OSV format.
    """
    osv_ecosystem = "npm" if ecosystem == "npm" else "PyPI"
    payload_dict = {
        "version": version,
        "package": {
            "name": package_name,
            "ecosystem": osv_ecosystem
        }
    }
    
    payload_bytes = json.dumps(payload_dict).encode("utf-8")
    cache_key = f"{osv_ecosystem}:{package_name}:{version}"
    
    cached_result = cache.get("osv", cache_key)
    if cached_result is not None:
        return cached_result
        
    req = urllib.request.Request(
        OSV_API_URL,
        data=payload_bytes,
        headers={"Content-Type": "application/json", "User-Agent": "DepRisk/1.0"}
    )
    
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())
            vulns = data.get("vulns", [])
            cache.set("osv", cache_key, vulns)
            return vulns
    except (urllib.error.URLError, json.JSONDecodeError):
        # Graceful failure: return empty list on failure, but don't cache the error
        return []
