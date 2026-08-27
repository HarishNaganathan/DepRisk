"""
Known Vulnerability Exposure (CVE/OSV) Check
"""
from typing import Dict, Any
from deprisk.sources.osv import check_vulnerabilities
from deprisk.cache import Cache

def check_cve(ecosystem: str, package_name: str, version: str, cache: Cache) -> Dict[str, Any]:
    if not version:
        return {"status": "unknown", "score": 0, "reason": "No version resolved", "evidence": None}
        
    vulns = check_vulnerabilities(ecosystem, package_name, version, cache)
    if not vulns:
        return {"status": "not_detected", "score": 0, "reason": "No known vulnerabilities", "evidence": None}
        
    highest_score = 0
    highest_severity = "UNKNOWN"
    cve_ids = []
    
    for vuln in vulns:
        cve_ids.extend(vuln.get("aliases", []))
        cve_ids.append(vuln.get("id"))
        
        # Check database_specific for severity if cvss is missing
        db_specific = vuln.get("database_specific", {})
        severity = db_specific.get("severity", "").upper()
        
        # Simple mapping for triage
        if severity == "CRITICAL" and highest_score < 50:
            highest_score, highest_severity = 50, "CRITICAL"
        elif severity == "HIGH" and highest_score < 40:
            highest_score, highest_severity = 40, "HIGH"
        elif (severity == "MODERATE" or severity == "MEDIUM") and highest_score < 25:
            highest_score, highest_severity = 25, "MEDIUM"
        elif severity == "LOW" and highest_score < 10:
            highest_score, highest_severity = 10, "LOW"
            
    # If there are vulns but we couldn't parse severity, we assume High by default for safety in triage
    if highest_score == 0 and vulns:
        highest_score = 40
        highest_severity = "HIGH (Assumed)"
        
    return {
        "status": "detected",
        "score": highest_score,
        "reason": f"{highest_severity} severity vulnerability found",
        "evidence": list(set([x for x in cve_ids if x]))[:5] # Top 5 IDs
    }
