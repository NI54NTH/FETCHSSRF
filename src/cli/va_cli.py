import argparse
import sys
from ..core.detector import Detector
from .utils import print_finding

def main():
    parser = argparse.ArgumentParser(description="SSRF VA Tool - Safe Detection Only")
    parser.add_argument("--target", help="Target URL to scan")
    parser.add_argument("--json", action="store_true", help="Output in JSON format")
    parser.add_argument("--report", action="store_true", help="Generate comprehensive pentest-style report")
    args = parser.parse_args()

    target = args.target
    if not target:
        # Read from stdin if no target provided
        if not sys.stdin.isatty():
             for line in sys.stdin:
                 scan_target(line.strip(), args.json, args.report)
        else:
            parser.print_help()
            sys.exit(1)
    else:
        scan_target(target, args.json, args.report)

def scan_target(url: str, json_output: bool, detailed_report: bool):
    # Initialize Detector in SAFE mode (no internal, no metadata)
    detector = Detector(use_internal=False, use_metadata=False)
    
    findings = list(detector.scan(url))
    
    if detailed_report:
        # Generate comprehensive report
        generate_detailed_report(findings, url)
    else:
        # Standard output
        for finding in findings:
            print_finding(finding, "json" if json_output else "text")

def generate_detailed_report(findings, target_url):
    """Generate comprehensive pentest-style vulnerability report."""
    if not findings:
        print("No vulnerabilities found.")
        return
    
    print("=" * 80)
    print("SSRF VULNERABILITY ASSESSMENT REPORT")
    print("=" * 80)
    print()
    
    for idx, finding in enumerate(findings, 1):
        print(f"\n{'='*80}")
        print(f"FINDING #{idx}")
        print('='*80)
        print()
        
        # Vulnerability Summary
        print("┌─ VULNERABILITY SUMMARY")
        print("│")
        print(f"│  Title:           Server-Side Request Forgery (SSRF)")
        print(f"│  Severity:        🔴 {finding.confidence}")
        print(f"│  Type:            {finding.vulnerability_type}")
        print(f"│  CWE:             CWE-918 (Server-Side Request Forgery)")
        print(f"│  Target:          {finding.target_url}")
        print(f"│  Payload:         {finding.payload.value}")
        print("│")
        print("└" + "─" * 78)
        print()
        
        # Proof of Concept
        print("┌─ PROOF OF CONCEPT (PoC)")
        print("│")
        print("│  Reproduce with:")
        print(f"│  {finding.poc_command}")
        print("│")
        print("└" + "─" * 78)
        print()
        
        # Technical Evidence
        print("┌─ TECHNICAL EVIDENCE")
        print("│")
        print(f"│  Baseline Response:")
        print(f"│    Status:  {finding.baseline_metrics.status_code}")
        print(f"│    Length:  {len(finding.baseline_metrics.body)} bytes")
        print(f"│    Time:    {finding.baseline_metrics.response_time_ms:.2f} ms")
        print("│")
        print(f"│  Mutation Response:")
        print(f"│    Status:  {finding.mutation_metrics.status_code}")
        print(f"│    Length:  {len(finding.mutation_metrics.body)} bytes")
        print(f"│    Time:    {finding.mutation_metrics.response_time_ms:.2f} ms")
        print("│")
        print("│  Differential Signals:")
        for signal in finding.signals:
            print(f"│    • {signal.signal_type}: {signal.description}")
        print("│")
        print("└" + "─" * 78)
        print()
        
        # Security Impact
        print("┌─ SECURITY IMPACT")
        print("│")
        print("│  This vulnerability allows attackers to:")
        print("│  • Access internal services (AWS metadata, Redis, databases)")
        print("│  • Scan internal network infrastructure")
        print("│  • Bypass firewall restrictions")
        print("│  • Read local files (file:// protocol)")
        print("│  • Perform port scanning on internal hosts")
        print("│")
        print("└" + "─" * 78)
        print()
        
        # Remediation
        print("┌─ REMEDIATION")
        print("│")
        print("│  Priority: 🔴 IMMEDIATE")
        print("│")
        print("│  1. Implement strict URL validation")
        print("│  2. Block private IP ranges (RFC 1918)")
        print("│  3. Only allow http:// and https:// schemes")
        print("│  4. Use allowlist for permitted domains")
        print("│")
        print("└" + "─" * 78)
        print()
    
    print("=" * 80)
    print(f"TOTAL FINDINGS: {len(findings)}")
    print("=" * 80)

if __name__ == "__main__":
    main()

