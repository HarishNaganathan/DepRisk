"""
DepRisk Scoring Engine
"""
from dataclasses import dataclass
from typing import Dict, Any, List
from deprisk.parsers import PackageDependency
from deprisk.cache import Cache
from deprisk.checks.cve import check_cve
from deprisk.checks.staleness import check_staleness
from deprisk.checks.typosquat import check_typosquat
from deprisk.checks.maintainer_change import check_maintainer_change

WEIGHTS = {
    "VULNERABILITY": 50,
    "TYPOSQUAT": 20,
    "STALENESS": 15,
    "MAINTAINER_CHANGE": 15
}

MAX_SCORE = 100

@dataclass
class PackageRiskResult:
    package: PackageDependency
    risk_score: int
    risk_band: str
    flags: List[str]
    top_reason: str
    check_results: Dict[str, Any]

def get_risk_band(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    elif score >= 50:
        return "HIGH"
    elif score >= 25:
        return "MODERATE"
    return "LOW"

def score_package(dep: PackageDependency, cache: Cache) -> PackageRiskResult:
    # 1. Run all checks
    cve_result = check_cve(dep.ecosystem, dep.name, dep.resolved_version, cache)
    staleness_result = check_staleness(dep.ecosystem, dep.name, cache)
    typosquat_result = check_typosquat(dep.ecosystem, dep.name)
    maintainer_result = check_maintainer_change(dep.ecosystem, dep.name, dep.resolved_version, cache)
    
    check_results = {
        "vulnerability": cve_result,
        "staleness": staleness_result,
        "typosquat": typosquat_result,
        "maintainer_change": maintainer_result
    }
    
    # 2. Aggregate scores
    total_score = (
        cve_result["score"] + 
        staleness_result["score"] + 
        typosquat_result["score"] + 
        maintainer_result["score"]
    )
    
    total_score = max(0, min(total_score, MAX_SCORE))
    
    # 3. Compile flags and top reason
    flags = []
    top_score = -1
    top_reason = "No significant risk detected"
    
    for check_name, res in check_results.items():
        if res["status"] == "detected":
            flags.append(check_name.upper())
            if res["score"] > top_score:
                top_score = res["score"]
                top_reason = res["reason"]
                
    if dep.resolution_status != "resolved":
        flags.append("UNRESOLVED")
        if top_score == -1:
            top_reason = f"Unresolved: {dep.error_reason}"
        
    return PackageRiskResult(
        package=dep,
        risk_score=total_score,
        risk_band=get_risk_band(total_score),
        flags=flags,
        top_reason=top_reason,
        check_results=check_results
    )
