import json
from rich.console import Console
from rich.table import Table
from typing import List, Any

console = Console()

def print_finding(finding: Any, output_format: str = "text"):
    if output_format == "json":
        # Convert dataclass to dict (simplified)
        data = {
            "target": finding.target_url,
            "vulnerability_type": finding.vulnerability_type, # NEW
            "payload": finding.payload.value,
            "category": finding.payload.category,
            "confidence": finding.confidence,
            "signals": [s.description for s in finding.signals],
            "baseline_time": finding.baseline_metrics.response_time_ms,
            "mutation_time": finding.mutation_metrics.response_time_ms,
            "baseline_status": finding.baseline_metrics.status_code,
            "mutation_status": finding.mutation_metrics.status_code,
            "poc_command": finding.poc_command # NEW
        }
        print(json.dumps(data))
    else:
        # Rich Text Output
        color = "green"
        if finding.confidence == "MEDIUM": color = "yellow"
        if finding.confidence == "HIGH": color = "red"
        
        console.print(f"[{color}][bold]{finding.vulnerability_type}[/bold] SSRF Detected on {finding.target_url}[/{color}]") # Changed Title
        console.print(f"  Confidence: {finding.confidence}")
        console.print(f"  Payload: {finding.payload.value} ({finding.payload.description})")
        
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Metric")
        table.add_column("Baseline")
        table.add_column("Mutation")
        
        table.add_row(
            "Status", 
            str(finding.baseline_metrics.status_code), 
            str(finding.mutation_metrics.status_code)
        )
        table.add_row(
            "Time (ms)", 
            f"{finding.baseline_metrics.response_time_ms:.0f}", 
            f"{finding.mutation_metrics.response_time_ms:.0f}"
        )
        table.add_row(
            "Length", 
            str(finding.baseline_metrics.content_length), 
            str(finding.mutation_metrics.content_length)
        )
        
        console.print(table)
        console.print("[bold]Reasoning & Evidence:[/bold]")
        for signal in finding.signals:
             console.print(f"  - [{color}]{signal.description}[/{color}]")
        
        # Print PoC
        console.print("\n[bold]Reproduce with curl:[/bold]")
        console.print(f"[cyan]{finding.poc_command}[/cyan]")
        console.print("-" * 40)
