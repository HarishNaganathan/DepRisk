"""
DepRisk: Dependency Resolution & Parsers
Phase 1
"""
import json
import re
import urllib.request
import urllib.error
from dataclasses import dataclass
from typing import Literal, Optional, List, Set, Dict, Any, Tuple
from packaging.requirements import Requirement, InvalidRequirement
from packaging.specifiers import SpecifierSet
from packaging.version import Version, InvalidVersion

Ecosystem = Literal["npm", "pypi"]
ResolutionSource = Literal["lockfile", "registry", "pinned", "manifest", "unknown"]
ResolutionStatus = Literal["resolved", "unresolved", "error"]

@dataclass(frozen=True)
class PackageDependency:
    name: str
    raw_name: str
    ecosystem: Ecosystem
    specifier: str
    resolved_version: Optional[str]
    resolution_source: ResolutionSource
    resolution_status: ResolutionStatus
    dependency_depth: int
    parent_package: Optional[str] = None
    error_reason: Optional[str] = None

def normalize_pypi_name(name: str) -> str:
    """Normalize a PyPI package name according to PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()

def parse_requirements_txt(path: str) -> List[PackageDependency]:
    """Parse a PyPI requirements.txt file."""
    deps = []
    with open(path, "r", encoding="utf-8-sig") as f:
        for line in f:
            line = line.split("#")[0].strip()
            if not line or line.startswith("-") or line.startswith("--"):
                continue
            
            try:
                req = Requirement(line)
                # If there are environment markers, we statically ignore them for simplicity 
                # or evaluate broadly. For DepRisk, we just take the base dependency.
                pinned_version = None
                res_source: ResolutionSource = "manifest"
                
                # Check if it's strictly pinned (== version)
                for spec in req.specifier:
                    if spec.operator == "==":
                        pinned_version = spec.version
                        res_source = "pinned"
                        break
                        
                deps.append(PackageDependency(
                    name=normalize_pypi_name(req.name),
                    raw_name=req.name,
                    ecosystem="pypi",
                    specifier=str(req.specifier) if req.specifier else "*",
                    resolved_version=pinned_version,
                    resolution_source=res_source,
                    resolution_status="resolved" if pinned_version else "unresolved",
                    dependency_depth=1
                ))
            except InvalidRequirement:
                pass # Skip malformed or complex lines for now
    return deps

def parse_package_json(path: str) -> List[PackageDependency]:
    """Parse npm package.json."""
    deps = []
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
        
    dep_dict = data.get("dependencies", {})
    # Optionally also merge devDependencies
    dep_dict.update(data.get("devDependencies", {}))
    
    for name, specifier in dep_dict.items():
        deps.append(PackageDependency(
            name=name.lower(),
            raw_name=name,
            ecosystem="npm",
            specifier=specifier,
            resolved_version=None, # Needs registry resolution
            resolution_source="manifest",
            resolution_status="unresolved",
            dependency_depth=1
        ))
    return deps

def parse_package_lock_json(path: str) -> List[PackageDependency]:
    """Parse npm package-lock.json and extract locked versions directly."""
    deps = []
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
        
    # Handle v2/v3 lockfile (packages)
    if "packages" in data:
        for node_modules_path, details in data["packages"].items():
            if not node_modules_path: # Root project itself
                continue
            
            # Extract just the package name from the path e.g., "node_modules/foo" -> "foo"
            parts = node_modules_path.split("node_modules/")
            if len(parts) > 1:
                name = parts[-1]
                version = details.get("version")
                if version:
                    deps.append(PackageDependency(
                        name=name.lower(),
                        raw_name=name,
                        ecosystem="npm",
                        specifier="locked",
                        resolved_version=version,
                        resolution_source="lockfile",
                        resolution_status="resolved",
                        dependency_depth=1 # We will treat lockfile contents flat for static analysis
                    ))
    elif "dependencies" in data:
        # Handle v1 lockfile
        for name, details in data["dependencies"].items():
            version = details.get("version")
            if version:
                deps.append(PackageDependency(
                    name=name.lower(),
                    raw_name=name,
                    ecosystem="npm",
                    specifier="locked",
                    resolved_version=version,
                    resolution_source="lockfile",
                    resolution_status="resolved",
                    dependency_depth=1
                ))
    
    return deps

def npm_semver_to_pep440(spec: str) -> str:
    """Very basic heuristic to convert simple npm semver to PEP440 specifiers."""
    spec = spec.strip()
    if spec.startswith("^"):
        # ^1.2.3 -> >=1.2.3, <2.0.0
        v = spec[1:]
        parts = v.split(".")
        if len(parts) > 0 and parts[0].isdigit():
            next_major = int(parts[0]) + 1
            return f">={v}, <{next_major}.0.0"
    elif spec.startswith("~"):
        # ~1.2.3 -> >=1.2.3, <1.3.0
        v = spec[1:]
        parts = v.split(".")
        if len(parts) > 1 and parts[1].isdigit():
            next_minor = int(parts[1]) + 1
            return f">={v}, <{parts[0]}.{next_minor}.0"
    # Fallback return spec
    return spec

def resolve_pypi_version(name: str, specifier: str) -> Tuple[Optional[str], Optional[str]]:
    """Query PyPI API to find highest version matching specifier."""
    if specifier == "*":
        specifier = ""
        
    try:
        url = f"https://pypi.org/pypi/{name}/json"
        req = urllib.request.Request(url, headers={'User-Agent': 'DepRisk/1.0'})
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode())
            
        releases = data.get("releases", {}).keys()
        if not releases:
            return None, "No releases found on PyPI"
            
        spec_set = SpecifierSet(specifier)
        valid_versions = []
        for r in releases:
            try:
                v = Version(r)
                if not v.is_prerelease and v in spec_set:
                    valid_versions.append(v)
            except InvalidVersion:
                continue
                
        if not valid_versions:
            return None, "No versions match specifier"
            
        latest = max(valid_versions)
        return str(latest), None
    except urllib.error.URLError as e:
        return None, f"Network error: {str(e)}"
    except Exception as e:
        return None, f"Resolution error: {str(e)}"

def resolve_npm_version(name: str, specifier: str) -> Tuple[Optional[str], Optional[str]]:
    """Query npm registry to find matching version. For simplicity in Phase 1, fetches latest tag or uses heuristic."""
    try:
        url = f"https://registry.npmjs.org/{name}"
        req = urllib.request.Request(url, headers={'User-Agent': 'DepRisk/1.0'})
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode())
            
        # Simplified: if spec is latest or * or we can't perfectly parse semver, use 'latest' tag
        dist_tags = data.get("dist-tags", {})
        latest_version = dist_tags.get("latest")
        
        # A full semver resolver is complex; as a fallback we return latest if available.
        # In a real scenario we would evaluate the versions array.
        if latest_version:
            return latest_version, None
        return None, "No latest tag found on registry"
    except urllib.error.URLError as e:
        return None, f"Network error: {str(e)}"
    except Exception as e:
        return None, f"Resolution error: {str(e)}"


def resolve_dependencies(initial_deps: List[PackageDependency], max_depth: int = 2) -> List[PackageDependency]:
    """
    Breadth-First Search resolution of transitive dependencies up to max_depth.
    """
    queue = initial_deps.copy()
    resolved_collection = []
    
    # Visited set: (ecosystem, name, version)
    visited: Set[Tuple[str, str, str]] = set()
    
    while queue:
        dep = queue.pop(0)
        
        # If it's already resolved (e.g. from lockfile or pinned)
        if dep.resolved_version:
            dep_key = (dep.ecosystem, dep.name, dep.resolved_version)
            if dep_key in visited:
                continue
            visited.add(dep_key)
            resolved_collection.append(dep)
            
            # Fetch transitive dependencies if we haven't reached max depth
            if dep.dependency_depth < max_depth:
                if dep.ecosystem == "pypi":
                    # Transitive PyPI
                    try:
                        url = f"https://pypi.org/pypi/{dep.name}/{dep.resolved_version}/json"
                        req = urllib.request.Request(url, headers={'User-Agent': 'DepRisk/1.0'})
                        with urllib.request.urlopen(req, timeout=5) as response:
                            data = json.loads(response.read().decode())
                            
                        requires = data.get("info", {}).get("requires_dist") or []
                        for req_str in requires:
                            # simple heuristic to skip extras/environment markers
                            if ";" in req_str:
                                continue 
                            try:
                                r = Requirement(req_str)
                                queue.append(PackageDependency(
                                    name=normalize_pypi_name(r.name),
                                    raw_name=r.name,
                                    ecosystem="pypi",
                                    specifier=str(r.specifier) if r.specifier else "*",
                                    resolved_version=None,
                                    resolution_source="manifest",
                                    resolution_status="unresolved",
                                    dependency_depth=dep.dependency_depth + 1,
                                    parent_package=dep.name
                                ))
                            except InvalidRequirement:
                                pass
                    except Exception:
                        pass
                        
                elif dep.ecosystem == "npm":
                    # Transitive NPM
                    try:
                        url = f"https://registry.npmjs.org/{dep.name}/{dep.resolved_version}"
                        req = urllib.request.Request(url, headers={'User-Agent': 'DepRisk/1.0'})
                        with urllib.request.urlopen(req, timeout=5) as response:
                            data = json.loads(response.read().decode())
                            
                        dependencies = data.get("dependencies", {})
                        for child_name, child_spec in dependencies.items():
                            queue.append(PackageDependency(
                                name=child_name.lower(),
                                raw_name=child_name,
                                ecosystem="npm",
                                specifier=child_spec,
                                resolved_version=None,
                                resolution_source="manifest",
                                resolution_status="unresolved",
                                dependency_depth=dep.dependency_depth + 1,
                                parent_package=dep.name
                            ))
                    except Exception:
                        pass

        else:
            # Need to resolve the version
            resolved_ver = None
            error = None
            if dep.ecosystem == "pypi":
                resolved_ver, error = resolve_pypi_version(dep.name, dep.specifier)
            elif dep.ecosystem == "npm":
                resolved_ver, error = resolve_npm_version(dep.name, dep.specifier)
                
            if resolved_ver:
                resolved_dep = PackageDependency(
                    name=dep.name,
                    raw_name=dep.raw_name,
                    ecosystem=dep.ecosystem,
                    specifier=dep.specifier,
                    resolved_version=resolved_ver,
                    resolution_source="registry",
                    resolution_status="resolved",
                    dependency_depth=dep.dependency_depth,
                    parent_package=dep.parent_package,
                    error_reason=None
                )
                queue.insert(0, resolved_dep) # Process it immediately as resolved
            else:
                failed_dep = PackageDependency(
                    name=dep.name,
                    raw_name=dep.raw_name,
                    ecosystem=dep.ecosystem,
                    specifier=dep.specifier,
                    resolved_version=None,
                    resolution_source="unknown",
                    resolution_status="unresolved",
                    dependency_depth=dep.dependency_depth,
                    parent_package=dep.parent_package,
                    error_reason=error
                )
                resolved_collection.append(failed_dep)
                
    return resolved_collection
