"""
Staleness Check
"""
import datetime
from typing import Dict, Any
from deprisk.sources.registry import get_pypi_metadata, get_npm_metadata
from deprisk.cache import Cache

def check_staleness(ecosystem: str, package_name: str, cache: Cache) -> Dict[str, Any]:
    metadata = None
    latest_date_str = None
    
    if ecosystem == "pypi":
        metadata = get_pypi_metadata(package_name, cache)
        if metadata and "releases" in metadata:
            dates = []
            for rel_ver, releases in metadata["releases"].items():
                for release in releases:
                    if "upload_time" in release:
                        dates.append(release["upload_time"])
            if dates:
                latest_date_str = max(dates)
    elif ecosystem == "npm":
        metadata = get_npm_metadata(package_name, cache)
        if metadata and "time" in metadata and "modified" in metadata["time"]:
            latest_date_str = metadata["time"]["modified"]
            
    if not latest_date_str:
        return {"status": "unknown", "score": 0, "reason": "Release date unavailable", "evidence": None}
        
    try:
        # e.g., '2023-01-01T12:00:00Z' -> Extract YYYY-MM-DD
        date_obj = datetime.datetime.strptime(latest_date_str[:10], "%Y-%m-%d")
        delta = datetime.datetime.utcnow() - date_obj
        years = delta.days / 365.25
        
        if years > 2:
            return {"status": "detected", "score": 15, "reason": ">2 years since last release", "evidence": latest_date_str}
        elif years > 1:
            return {"status": "detected", "score": 7, "reason": "1-2 years since last release", "evidence": latest_date_str}
        else:
            return {"status": "not_detected", "score": 0, "reason": "<1 year since last release", "evidence": latest_date_str}
    except Exception:
        return {"status": "unknown", "score": 0, "reason": "Failed to parse release date", "evidence": latest_date_str}
