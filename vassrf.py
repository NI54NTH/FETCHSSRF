#!/usr/bin/env python3
"""
VAssrf - Interactive SSRF Vulnerability Assessment Tool (With Deduplication)
"""

import sys
from src.core.detector import Detector
from src.core.requester import Requester

def print_banner():
    """Display tool banner"""
    print("\n" + "="*80)
    print(" " * 25 + "VAssrf - SSRF Scanner")
    print(" " * 20 + "Vulnerability Assessment Mode")
    print("="*80 + "\n")

def print_progress(current, total):
    """Print a progress bar"""
    import sys
    
    # Calculate percentage
    if total <= 0:
        percent = 0
    else:
        percent = (current / total) * 100
        if percent > 100: percent = 100

    bar_length = 40
    # Dynamic total adjustment if current exceeds total (so bar doesn't break)
    safe_total = total if total > current else current
    
    filled_length = int(bar_length * current // safe_total) if safe_total > 0 else 0
    if filled_length > bar_length: filled_length = bar_length
    
    bar = '#' * filled_length + '-' * (bar_length - filled_length)
    
    sys.stdout.write(f'\r[{bar}] {percent:.1f}% ({current}/{safe_total})')
    sys.stdout.flush()

def print_menu():
    """Display main menu"""
    print("Select Scan Mode:")
    print("  [1] URL Scan - Test URL parameters for SSRF")
    print("  [2] Form Scan - Test HTML forms for SSRF")
    print("  [3] Advanced Scan - Full Bypass & Protocol Scan (Cloud Metadata)")
    print("  [4] Custom Scan - Load Payloads from File")
    print("  [5] Exit")
    print()

def get_user_choice():
    """Get user's menu choice"""
    while True:
        choice = input("Enter your choice (1-5): ").strip()
        if choice in ['1', '2', '3', '4', '5']:
            return choice
        print("Invalid choice. Please enter 1-5.")

def deduplicate_findings(findings):
    """
    Deduplicate findings by grouping them by (endpoint, parameter).
    Keep only the highest severity finding for each unique vulnerability.
    """
    severity_order = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'NONE': 0}
    
    # Group findings by (endpoint, parameter)
    grouped = {}
    
    for finding in findings:
        # Extract endpoint and parameter
        target_url = finding.target_url
        
        if '?' in target_url:
            endpoint = target_url.split('?')[0]
            params_str = target_url.split('?')[1]
            # Extract parameter name (before =)
            param = params_str.split('=')[0] if '=' in params_str else params_str
        elif 'Form Input:' in target_url:
            parts = target_url.split('(Form Input: ')
            endpoint = parts[0].strip()
            param = parts[1].rstrip(')')
        else:
            endpoint = target_url
            param = "N/A"
        
        key = (endpoint, param)
        
        # Keep the finding with highest severity
        if key not in grouped:
            grouped[key] = finding
        else:
            # Compare severity
            current_severity = severity_order.get(grouped[key].confidence, 0)
            new_severity = severity_order.get(finding.confidence, 0)
            
            if new_severity > current_severity:
                grouped[key] = finding
    
    return list(grouped.values())

def url_scan_mode():
    """URL parameter scanning mode"""
    print("\n" + "-"*80)
    print("URL SCAN MODE")
    print("-"*80)
    
    target = input("\nEnter target URL: ").strip()
    if not target:
        print("Error: URL cannot be empty")
        return
    
    print(f"\n[*] Starting URL scan on: {target}")
    print("[*] Testing URL parameters with all payloads...")
    print()
    
    detector = Detector(use_internal=False, use_metadata=False)
    findings = list(detector.scan(target, verbose=False, progress_callback=print_progress))
    print() # Newline after progress bar
    
    if findings:
        # Deduplicate findings
        unique_findings = deduplicate_findings(findings)
        print(f"[*] Found {len(findings)} total detections, {len(unique_findings)} unique vulnerabilities\n")
        print_findings(unique_findings)
    else:
        print("\n[!] No SSRF vulnerabilities found.")

def form_scan_mode():
    """HTML form scanning mode"""
    print("\n" + "-"*80)
    print("FORM SCAN MODE")
    print("-"*80)
    
    target = input("\nEnter URL containing the form: ").strip()
    if not target:
        print("Error: URL cannot be empty")
        return
    
    print(f"\n[*] Starting form scan on: {target}")
    print("[*] Fetching page and extracting forms...")
    
    detector = Detector(use_internal=False, use_metadata=False)
    requester = Requester()
    
    # Fetch page
    baseline = requester.send_request(target)
    
    # Extract forms
    if baseline.body and 'text/html' in baseline.headers.get('Content-Type', ''):
        forms = detector._extract_forms(baseline.body, target)
        
        if not forms:
            print("\n[!] No HTML forms found on this page.")
            return
        
        print(f"[+] Found {len(forms)} form(s)")
        print("[*] Testing form inputs with all payloads...")
        print()
        
        # Scan for SSRF in forms
        findings = list(detector.scan(target, verbose=False, progress_callback=print_progress))
        print() # Newline after progress bar
        
        if findings:
            # Filter for form-based findings
            form_findings = [f for f in findings if 'Form Input' in f.target_url]
            if form_findings:
                # Deduplicate
                unique_findings = deduplicate_findings(form_findings)
                print(f"[*] Found {len(form_findings)} total detections, {len(unique_findings)} unique vulnerabilities\n")
                print_findings(unique_findings)
            else:
                print("\n[!] No SSRF vulnerabilities found in forms.")
        else:
            print("\n[!] No SSRF vulnerabilities found.")
    else:
        print("\n[!] Target does not return HTML content.")

def print_findings(findings):
    """Print findings in detailed format"""
    print("\n" + "="*80)
    print(f"VULNERABILITY REPORT - {len(findings)} Unique Finding(s)")
    print("="*80 + "\n")
    
    for idx, finding in enumerate(findings, 1):
        print(f"\n{'─'*80}")
        print(f"FINDING #{idx}")
        print('─'*80)
        
        # Extract endpoint and parameter
        target_url = finding.target_url
        if '?' in target_url:
            endpoint = target_url.split('?')[0]
            params = target_url.split('?')[1]
        elif 'Form Input:' in target_url:
            parts = target_url.split('(Form Input: ')
            endpoint = parts[0].strip()
            param = parts[1].rstrip(')')
            params = f"Form field: {param}"
        else:
            endpoint = target_url
            params = "N/A"
        
        # Vulnerability details
        print(f"\n┌─ VULNERABILITY SUMMARY")
        print(f"│")
        print(f"│  Vulnerability Type:  {finding.vulnerability_type}")
        print(f"│  Severity:            {finding.confidence}")
        print(f"│  Endpoint:            {endpoint}")
        print(f"│  Parameter:           {params}")
        print(f"│  Payload Used:        {finding.payload.value}")
        print(f"│")
        print(f"└{'─'*78}")
        
        # Technical description
        print(f"\n┌─ VULNERABILITY DESCRIPTION")
        print(f"│")
        
        # Generate detailed description based on vulnerability type
        if "Error-Based" in finding.vulnerability_type:
            print(f"│  This endpoint is vulnerable to Error-Based SSRF. The application accepts")
            print(f"│  user-supplied URLs and attempts to fetch them server-side. When an invalid")
            print(f"│  or unreachable URL is provided, the server returns an error response,")
            print(f"│  revealing that the request was processed.")
            print(f"│")
            print(f"│  WHY IT'S VULNERABLE:")
            print(f"│  • The server makes HTTP requests based on user input")
            print(f"│  • No validation of the URL scheme or destination")
            print(f"│  • Error responses differ from successful responses")
            print(f"│  • An attacker can probe internal network resources")
        
        elif "Full Read" in finding.vulnerability_type:
            print(f"│  This endpoint is vulnerable to Full Read SSRF. The application fetches")
            print(f"│  user-supplied URLs and returns the complete response content to the user.")
            print(f"│  This is the most severe type of SSRF as it allows direct data exfiltration.")
            print(f"│")
            print(f"│  WHY IT'S VULNERABLE:")
            print(f"│  • The server fetches arbitrary URLs without validation")
            print(f"│  • The full response content is returned to the attacker")
            print(f"│  • No IP address or scheme filtering is implemented")
            print(f"│  • Internal services can be accessed and their responses read")
        
        elif "Blind" in finding.vulnerability_type or "Time" in finding.vulnerability_type:
            print(f"│  This endpoint is vulnerable to Blind/Time-Based SSRF. The application")
            print(f"│  makes server-side requests but doesn't return the response content.")
            print(f"│  However, the request timing reveals whether the request succeeded.")
            print(f"│")
            print(f"│  WHY IT'S VULNERABLE:")
            print(f"│  • The server makes requests to user-supplied URLs")
            print(f"│  • Response time differs for valid vs invalid targets")
            print(f"│  • Can be used to scan internal network ports")
            print(f"│  • Timing side-channel reveals request success/failure")
        
        else:
            print(f"│  This endpoint accepts user-supplied URLs and makes server-side HTTP")
            print(f"│  requests without proper validation. This allows an attacker to make")
            print(f"│  the server send requests to arbitrary destinations.")
            print(f"│")
            print(f"│  WHY IT'S VULNERABLE:")
            print(f"│  • No URL validation or sanitization")
            print(f"│  • Server acts as a proxy for attacker-controlled requests")
            print(f"│  • Can access internal network resources")
        
        print(f"│")
        print(f"└{'─'*78}")
        
        # Proof of concept
        print(f"\n┌─ PROOF OF CONCEPT")
        print(f"│")
        print(f"│  {finding.poc_command}")
        print(f"│")
        print(f"└{'─'*78}")
        
        # Evidence
        print(f"\n┌─ TECHNICAL EVIDENCE")
        print(f"│")
        print(f"│  Baseline Response:")
        print(f"│    Status Code:  {finding.baseline_metrics.status_code}")
        print(f"│    Length:        {len(finding.baseline_metrics.body)} bytes")
        print(f"│    Time:          {finding.baseline_metrics.response_time_ms:.2f} ms")
        print(f"│")
        print(f"│  Malicious Response:")
        print(f"│    Status Code:  {finding.mutation_metrics.status_code}")
        print(f"│    Length:        {len(finding.mutation_metrics.body)} bytes")
        print(f"│    Time:          {finding.mutation_metrics.response_time_ms:.2f} ms")
        print(f"│")
        print(f"│  Differential Signals:")
        for signal in finding.signals:
            print(f"│    • {signal.signal_type}: {signal.description}")
        print(f"│")
        print(f"└{'─'*78}")
        
        print()
    
    print("="*80)
    print(f"Scan Complete - {len(findings)} Unique Vulnerability/ies Found")
    print("="*80 + "\n")



def advanced_scan_mode():
    """Advanced scan with all bypasses and schemes"""
    print("\n" + "-"*80)
    print("ADVANCED SCAN MODE (Bypass & Schemes Enabled)")
    print("-"*80)
    
    target = input("\nEnter target URL: ").strip()
    if not target:
        print("Error: URL cannot be empty")
        return
    
    print(f"\n[*] Starting ADVANCED scan on: {target}")
    # Enable EVERYTHING
    detector = Detector(
        use_internal=True, 
        use_metadata=True, 
        use_schemes=True, 
        use_bypass=True
    )
    
    print("[*] Testing with Extended Payload Set (Schemes, IPv6, Bypasses, Cloud Metadata)...")
    findings = list(detector.scan(target, verbose=False, progress_callback=print_progress))
    print() # Newline after progress bar
    
    if findings:
        unique_findings = deduplicate_findings(findings)
        print(f"[*] Found {len(findings)} total detections, {len(unique_findings)} unique vulnerabilities\n")
        print_findings(unique_findings)
    else:
        print("\n[!] No SSRF vulnerabilities found.")

def custom_scan_mode():
    """Scan with custom payload file"""
    print("\n" + "-"*80)
    print("CUSTOM WORDLIST SCAN MODE")
    print("-"*80)
    
    target = input("\nEnter target URL: ").strip()
    if not target:
        print("Error: URL cannot be empty")
        return

    wordlist = input("Enter path to payload file (e.g. payloads.txt): ").strip()
    import os
    if not os.path.exists(wordlist):
        print(f"Error: File '{wordlist}' not found.")
        return

    print(f"\n[*] Starting CUSTOM scan on: {target}")
    print(f"[*] Using wordlist: {wordlist}")
    
    # Just basic detection + Custom List
    detector = Detector(
        use_internal=False, 
        use_metadata=False,
        custom_payloads_file=wordlist
    )
    
    findings = list(detector.scan(target, verbose=False, progress_callback=print_progress))
    print() # Newline after progress bar
    
    if findings:
        unique_findings = deduplicate_findings(findings)
        print(f"[*] Found {len(findings)} total detections, {len(unique_findings)} unique vulnerabilities\n")
        print_findings(unique_findings)
    else:
        print("\n[!] No SSRF vulnerabilities found.")

def main():
    """Main interactive loop"""
    print_banner()
    
    while True:
        print_menu()
        choice = get_user_choice()
        
        if choice == '1':
            url_scan_mode()
        elif choice == '2':
            form_scan_mode()
        elif choice == '3':
            advanced_scan_mode()
        elif choice == '4':
            custom_scan_mode()
        elif choice == '5':
            print("\nExiting VAssrf. Goodbye!\n")
            sys.exit(0)
        
        print("\n" + "="*80 + "\n")

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nInterrupted by user. Exiting...\n")
        sys.exit(0)
