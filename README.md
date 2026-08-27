# DepRisk

Static dependency risk analyzer for detecting software supply-chain risks.

## Overview

Modern software development relies heavily on third-party dependencies, making the software supply chain a prime target for malicious actors. Incidents such as the `xz-utils` backdoor and `event-stream` compromise demonstrate how threat actors exploit trust in package repositories.

**DepRisk** addresses this problem by statically evaluating third-party dependencies against known risk indicators. It is a heuristic risk-analysis and triage tool designed to help developers flag suspicious packages based on observable signals.

*Note: DepRisk is an analysis tool, not a malware scanner. It identifies heuristic risk indicators that warrant human review; it does not claim to definitively detect malicious code.*

## Features

- **Manifest Parsing**: Supports Python `requirements.txt` and npm `package.json` / `package-lock.json`.
- **Dependency Resolution**: Performs static Breadth-First Search (BFS) resolution of dependencies.
- **Transitive Dependency Analysis**: Configurable depth limit to analyze immediate transitive dependencies without unbounded network calls.
- **Known Vulnerability Exposure (OSV)**: Queries the public OSV.dev API for verified vulnerability exposure.
- **Package Registry Metadata**: Fetches real-time metadata from PyPI and the npm Registry.
- **Staleness Checking**: Flags unmaintained packages based on time since the last release.
- **Typosquatting Analysis**: Calculates Levenshtein edit distances against a static corpus of top-downloaded packages to identify suspicious name collisions.
- **Maintainer-Change Checks**: Uses registry metadata to identify sudden ownership or publisher handoffs.
- **Weighted Risk Scoring**: Calculates an explainable 0–100 composite risk score for each package.
- **API Caching**: Local JSON-based caching to prevent excessive network requests to public APIs.
- **Reporting**: Provides aligned terminal tables and structured JSON exports.

## How It Works

DepRisk operates as a linear static analysis pipeline:

```text
Manifest
   ↓
Parse dependencies
   ↓
Resolve dependency versions (Local / Registry)
   ↓
Analyze risk factors (OSV, Staleness, Typosquat, Maintainer)
   ↓
Calculate 0–100 score
   ↓
Terminal / JSON report
```

1. **Parsing & Resolution**: It reads the provided manifest. If a lockfile is available, it prefers the deterministic locked versions. Otherwise, it queries the ecosystem registry to resolve the appropriate version constraints.
2. **Analysis**: Each resolved dependency is evaluated against the risk checks.
3. **Scoring & Reporting**: The results are aggregated, clamped, and reported.

## Risk Scoring

DepRisk uses a heuristic weighted scoring model. The maximum total score is clamped strictly between **0 and 100**, and mapped to risk bands (`LOW`, `MODERATE`, `HIGH`, `CRITICAL`).

* **Vulnerability Exposure (Max 50 points)**: Immediate, verified technical exposure (e.g., CVSS Critical/High severities from OSV).
* **Typosquat Suspicion (Max 20 points)**: High-intent threat heuristic based on edit distance to top ecosystem packages.
* **Staleness (Max 15 points)**: Hygiene heuristic identifying unmaintained packages (>2 years since last release).
* **Maintainer Change (Max 15 points)**: Supply-chain vector heuristic identifying complete turnover in package ownership.

## Installation

DepRisk requires Python 3.11+.

1. Clone the repository and navigate to the project directory:
   ```bash
   git clone <repository_url>
   cd deprisk
   ```
2. (Optional) Create and activate a virtual environment:
   ```bash
   # Windows
   python -m venv .venv
   .venv\Scripts\activate
   
   # Linux/macOS
   python3 -m venv .venv
   source .venv/bin/activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

DepRisk provides a primary `scan` command via its Click-based CLI.

```bash
# Scan a Python requirements file
python -m deprisk.cli scan requirements.txt

# Scan an npm package.json with a custom transitive depth of 3
python -m deprisk.cli scan package.json --max-depth 3

# Scan a lockfile and export the full diagnostic output to JSON
python -m deprisk.cli scan package-lock.json --json report.json

# Force fresh API requests by disabling the local cache
python -m deprisk.cli scan requirements.txt --no-cache
```

## Example Output

```text
Parsing requirements.txt...
Found 2 direct dependencies. Resolving transitive tree (max depth: 2)...
Resolved tree size: 2 packages. Scoring risks...

Package                   Version         Score   Risk       Top Reason                               Flags
------------------------------------------------------------------------------------------------------------------------
reqeusts                  2.28.1          20      LOW        Suspicious name collision (1 edit dis... TYPOSQUAT
urllib3                   Unknown         0       LOW        Unresolved: No version resolved          UNRESOLVED
------------------------------------------------------------------------------------------------------------------------
Total packages scanned: 2
```

## Project Structure

```text
deprisk/
├── __init__.py
├── parsers.py                # Manifest parsing and BFS dependency resolution
├── cache.py                  # Local JSON cache for API responses
├── scoring.py                # 0-100 heuristic scoring and aggregation logic
├── report.py                 # Terminal formatting and JSON export
├── cli.py                    # Click CLI entrypoint
├── sources/                  # Data source integrations
│   ├── osv.py                # OSV.dev vulnerability lookup
│   └── registry.py           # PyPI and npm API clients
└── checks/                   # Individual risk checks
    ├── cve.py                # Vulnerability evaluation
    ├── maintainer_change.py  # Ownership transfer heuristics
    ├── staleness.py          # Release date validation
    └── typosquat.py          # Static corpus edit-distance comparison
tests/                        # Mocked unit tests
```

## Testing

DepRisk includes a robust unit testing suite. To adhere to security best practices and prevent API rate-limiting, all external network requests to OSV, PyPI, and npm are strictly mocked.

To run the tests:

```bash
python -m unittest discover tests/
```
Alternatively, you can use `pytest` if installed:
```bash
pytest
```

## Design Decisions

* **CLI First**: Designed as a standalone terminal tool to easily integrate into local developer workflows or basic CI checks without requiring a heavy web backend or database.
* **Static Analysis**: The tool inspects metadata only. It intentionally avoids executing `pip install`, `npm install`, or arbitrary `setup.py` scripts to guarantee the scanner itself cannot be compromised by malicious package lifecycles.
* **Heuristic Scoring**: Uses proxy indicators (like ownership changes and staleness) because registries lack absolute indicators of compromise.
* **Mocked API Tests**: Ensures the test suite remains fast, deterministic, and usable offline.
* **Minimal Dependencies**: The project deliberately avoids heavy abstractions, ML models, or complex frameworks to remain auditable and maintainable.

## Limitations

* **Heuristics are Not Guarantees**: A score of `LOW` does not guarantee a package is safe, nor does a score of `HIGH` guarantee a package contains malware.
* **Typosquat Corpus**: The static typosquatting analysis only compares against a curated top-package corpus. It will not detect typosquats of obscure dependencies.
* **Registry Availability**: The scanner's resolution accuracy is limited by the availability and rate limits of public registry APIs (PyPI/npm) if a lockfile is absent.
* **npm SemVer Resolution**: Due to the complexity of Node's semantic versioning engine, DepRisk's static `package.json` resolver uses a simplified heuristic. Using `package-lock.json` is highly recommended for exact version accuracy.
* **Maintainer History Constraints**: npm and PyPI JSON APIs do not expose a comprehensive historical ledger of ownership transfers. DepRisk approximates this using available author metadata.

## Future Improvements

* Deeper lockfile analysis (e.g., integrity hash validation).
* Improved semantic version evaluation for dynamic manifest files.
* Expansion of the static typosquat corpus.
* Capability to aggregate historical scan reports to track risk over time.
