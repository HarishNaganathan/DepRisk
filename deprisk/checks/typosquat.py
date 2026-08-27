"""
Typosquat Risk Check
"""
from typing import Dict, Any

# Static corpus for MVP
TOP_PACKAGES = {
    "npm": ["lodash", "chalk", "request", "commander", "express", "react", "debug", "async", "bluebird", "uuid"],
    "pypi": ["requests", "urllib3", "boto3", "botocore", "certifi", "idna", "charset-normalizer", "typing-extensions", "pandas", "numpy"]
}

def levenshtein(s1: str, s2: str) -> int:
    """Pure-Python implementation of Levenshtein edit distance."""
    if len(s1) < len(s2):
        return levenshtein(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

def check_typosquat(ecosystem: str, package_name: str) -> Dict[str, Any]:
    corpus = TOP_PACKAGES.get(ecosystem, [])
    normalized = package_name.lower().replace("-", "").replace("_", "")
    
    for pop in corpus:
        pop_norm = pop.lower().replace("-", "").replace("_", "")
        if normalized == pop_norm:
            if package_name != pop:
                return {"status": "detected", "score": 20, "reason": "Suspicious name collision (typosquat)", "evidence": f"Matches '{pop}'"}
            else:
                return {"status": "not_detected", "score": 0, "reason": "Exact match with popular package", "evidence": None}
        
        dist = levenshtein(normalized, pop_norm)
        if dist == 1 and len(normalized) > 4:
            return {"status": "detected", "score": 20, "reason": "Suspicious name collision (1 edit distance)", "evidence": f"Very close to '{pop}'"}
            
    return {"status": "not_detected", "score": 0, "reason": "No typosquatting detected", "evidence": None}
