"""
DepRisk Reporting Module
"""
import json
import click
from typing import List
import dataclasses
from deprisk.scoring import PackageRiskResult

def print_terminal_report(results: List[PackageRiskResult]):
    """Print an aligned ASCII table to the terminal."""
    if not results:
        click.secho("No dependencies found to report.", fg="yellow")
        return
        
    # Sort results by score descending
    sorted_results = sorted(results, key=lambda x: x.risk_score, reverse=True)
    
    # Define columns and formatting
    click.echo("")
    header = f"{'Package':<25} {'Version':<15} {'Score':<7} {'Risk':<10} {'Top Reason':<40} {'Flags'}"
    click.echo(header)
    click.echo("-" * 120)
    
    for res in sorted_results:
        pkg_name = (res.package.name[:22] + '...') if len(res.package.name) > 25 else res.package.name
        version = res.package.resolved_version or "Unknown"
        version = (version[:12] + '...') if len(version) > 15 else version
        score = str(res.risk_score)
        
        # Colorize risk band
        band = res.risk_band
        color = "white"
        if band == "CRITICAL":
            color = "red"
        elif band == "HIGH":
            color = "yellow"
        elif band == "MODERATE":
            color = "blue"
        elif band == "LOW":
            color = "green"
            
        reason = (res.top_reason[:37] + '...') if len(res.top_reason) > 40 else res.top_reason
        flags = ",".join(res.flags)
        
        # We need to construct the line carefully to apply color only to the Risk column
        styled_risk = click.style(f"{band:<10}", fg=color, bold=True)
        
        line_start = f"{pkg_name:<25} {version:<15} {score:<7} "
        line_end = f" {reason:<40} {flags}"
        click.echo(line_start + styled_risk + line_end)
        
    click.echo("-" * 120)
    click.echo(f"Total packages scanned: {len(results)}")

def export_json_report(results: List[PackageRiskResult], output_path: str):
    """Export results to a JSON file."""
    data_list = []
    
    # Sort results by score descending
    sorted_results = sorted(results, key=lambda x: x.risk_score, reverse=True)
    
    for res in sorted_results:
        # Convert dataclasses to dicts
        data = dataclasses.asdict(res)
        data_list.append(data)
        
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data_list, f, indent=2)
    click.secho(f"\nJSON report exported to {output_path}", fg="green")
