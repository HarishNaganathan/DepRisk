"""
Maintainer / Ownership Change Check
"""
from typing import Dict, Any
from deprisk.sources.registry import get_pypi_metadata, get_npm_metadata
from deprisk.cache import Cache

def check_maintainer_change(ecosystem: str, package_name: str, resolved_version: str, cache: Cache) -> Dict[str, Any]:
    if not resolved_version:
        return {"status": "unknown", "score": 0, "reason": "No version resolved", "evidence": None}

    if ecosystem == "npm":
        metadata = get_npm_metadata(package_name, cache)
        if metadata and "versions" in metadata:
            versions = metadata["versions"]
            latest_version = metadata.get("dist-tags", {}).get("latest")
            
            resolved_info = versions.get(resolved_version, {})
            latest_info = versions.get(latest_version, {}) if latest_version else {}
            
            res_maintainers = set([m.get("name") for m in resolved_info.get("maintainers", []) if isinstance(m, dict)])
            lat_maintainers = set([m.get("name") for m in latest_info.get("maintainers", []) if isinstance(m, dict)])
            
            if res_maintainers and lat_maintainers:
                if not res_maintainers.intersection(lat_maintainers):
                    return {"status": "detected", "score": 15, "reason": "Complete maintainer change detected", "evidence": f"Old: {list(res_maintainers)}, New: {list(lat_maintainers)}"}
                else:
                    return {"status": "not_detected", "score": 0, "reason": "Maintainers overlap", "evidence": None}
                    
    elif ecosystem == "pypi":
        return {"status": "unknown", "score": 0, "reason": "Reliable maintainer history not exposed in PyPI API", "evidence": None}

    return {"status": "unknown", "score": 0, "reason": "Insufficient metadata to determine", "evidence": None}
