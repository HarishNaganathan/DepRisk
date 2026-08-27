"""
DepRisk CLI Entrypoint
"""
import os
import click
from typing import List
from deprisk.parsers import (
    parse_package_json, 
    parse_package_lock_json, 
    parse_requirements_txt, 
    resolve_dependencies,
    PackageDependency
)
from deprisk.cache import Cache
from deprisk.scoring import score_package, PackageRiskResult
from deprisk.report import print_terminal_report, export_json_report

@click.group()
def cli():
    """DepRisk - Software Supply Chain Risk Scorer"""
    pass

@cli.command()
@click.argument('manifest_file', type=click.Path(exists=True))
@click.option('--max-depth', default=2, type=int, help='Maximum depth for transitive dependency resolution.')
@click.option('--json', 'json_output', type=click.Path(), help='Path to export JSON report.')
@click.option('--no-cache', is_flag=True, help='Disable local API caching.')
def scan(manifest_file: str, max_depth: int, json_output: str, no_cache: bool):
    """Scan a dependency manifest file for supply chain risks."""
    
    filename = os.path.basename(manifest_file).lower()
    
    initial_deps: List[PackageDependency] = []
    
    click.echo(f"Parsing {filename}...")
    if filename == "package.json":
        initial_deps = parse_package_json(manifest_file)
    elif filename == "package-lock.json":
        initial_deps = parse_package_lock_json(manifest_file)
    elif filename == "requirements.txt":
        initial_deps = parse_requirements_txt(manifest_file)
    else:
        click.secho("Unsupported file type. Must be package.json, package-lock.json, or requirements.txt.", fg="red")
        return
        
    if not initial_deps:
        click.secho("No dependencies found in the file.", fg="yellow")
        return
        
    click.echo(f"Found {len(initial_deps)} direct dependencies. Resolving transitive tree (max depth: {max_depth})...")
    
    resolved_tree = resolve_dependencies(initial_deps, max_depth=max_depth)
    click.echo(f"Resolved tree size: {len(resolved_tree)} packages. Scoring risks...")
    
    cache = Cache(disabled=no_cache)
    results: List[PackageRiskResult] = []
    
    with click.progressbar(resolved_tree, label='Scoring') as bar:
        for dep in bar:
            result = score_package(dep, cache)
            results.append(result)
            
    print_terminal_report(results)
    
    if json_output:
        export_json_report(results, json_output)

if __name__ == '__main__':
    cli()
