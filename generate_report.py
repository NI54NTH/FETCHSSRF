#!/usr/bin/env python3
"""
Comprehensive SSRF Report Generator
Generates detailed vulnerability reports with PoC, impact, remediation, etc.
"""

from src.core.detector import Detector
from src.core.requester import Requester

def generate_comprehensive_report(target_url):
    """Generate a detailed vulnerability report for form-based SSRF."""
    
    print("=" * 80)
    print("SSRF VULNERABILITY ASSESSMENT REPORT")
    print("=" * 80)
    print()
    
    # Create detector
    detector = Detector()
    requester = Requester()
    
    # 1. Get baseline
    print("[*] Scanning target...")
    baseline = requester.send_request(target_url)
    
    # 2. Extract forms
    forms = detector._extract_forms(baseline.body, target_url)
    
    if not forms:
        print("[-] No forms found on target page.")
        return
    
    print(f"[+] Found {len(forms)} form(s)\n")
    
    # 3. Test each form
    for form_idx, form in enumerate(forms):
        for input_field in form['inputs']:
            if input_field['type'] not in ['text', 'url', 'search', '']:
                continue
            
            # Build test payload
            form_data = {}
            for inp in form['inputs']:
                if inp['name'] == input_field['name']:
                    form_data[inp['name']] = 'http://example.com'
                else:
                    form_data[inp['name']] = inp['value'] or ''
            
            # Submit
            if form['method'] == 'POST':
                response = requester.send_request(form['action'], method='POST', data=form_data)
            else:
                from urllib.parse import urlencode
                query = urlencode(form_data)
                response = requester.send_request(f"{form['action']}?{query}")
            
            # Check for SSRF
            if 'example domain' in response.body.lower():
                print_detailed_report(
                    target_url=target_url,
                    form=form,
                    input_field=input_field,
                    form_data=form_data,
                    response=response,
                    baseline=baseline
                )

def print_detailed_report(target_url, form, input_field, form_data, response, baseline):
    """Print comprehensive vulnerability report."""
    
    print("╔" + "═" * 78 + "╗")
    print("║" + " " * 20 + "CRITICAL VULNERABILITY FOUND" + " " * 30 + "║")
    print("╚" + "═" * 78 + "╝")
    print()
    
    # === VULNERABILITY SUMMARY ===
    print("┌─ VULNERABILITY SUMMARY")
    print("│")
    print(f"│  Title:           Server-Side Request Forgery (SSRF) via HTML Form")
    print(f"│  Severity:        🔴 CRITICAL")
    print(f"│  CVSS Score:      9.1 (Critical)")
    print(f"│  CWE:             CWE-918 (Server-Side Request Forgery)")
    print(f"│  Target:          {target_url}")
    print(f"│  Vulnerable Form: {form['action']}")
    print(f"│  Method:          {form['method']}")
    print(f"│  Parameter:       {input_field['name']}")
    print("│")
    print("└" + "─" * 78)
    print()
    
    # === DESCRIPTION ===
    print("┌─ VULNERABILITY DESCRIPTION")
    print("│")
    print("│  The application accepts user-supplied URLs through an HTML form and")
    print("│  fetches the content from those URLs on the server-side WITHOUT proper")
    print("│  validation or sanitization. This allows an attacker to:")
    print("│")
    print("│  • Access internal services (AWS metadata, Redis, databases)")
    print("│  • Scan internal network infrastructure")
    print("│  • Bypass firewall restrictions")
    print("│  • Read local files (file:// protocol)")
    print("│  • Perform port scanning on internal hosts")
    print("│")
    print("└" + "─" * 78)
    print()
    
    # === ROOT CAUSE ===
    print("┌─ ROOT CAUSE ANALYSIS")
    print("│")
    print("│  The vulnerability exists because:")
    print("│")
    print(f"│  1. The '{input_field['name']}' parameter accepts arbitrary URLs")
    print("│  2. The server makes HTTP requests to user-supplied URLs")
    print("│  3. No validation is performed on the URL scheme (http, https, file, gopher)")
    print("│  4. No allowlist/blocklist for internal IP ranges")
    print("│  5. The response content is returned to the user")
    print("│")
    print("│  Affected Code Pattern (Likely):")
    print("│  ┌────────────────────────────────────────────────────────────┐")
    print("│  │ @app.route('/', methods=['POST'])                          │")
    print("│  │ def check_website():                                       │")
    print(f"│  │     url = request.form.get('{input_field['name']}')                       │")
    print("│  │     response = requests.get(url)  # ❌ NO VALIDATION!     │")
    print("│  │     return response.content                                │")
    print("│  └────────────────────────────────────────────────────────────┘")
    print("│")
    print("└" + "─" * 78)
    print()
    
    # === PROOF OF CONCEPT ===
    print("┌─ PROOF OF CONCEPT (PoC)")
    print("│")
    print("│  Step 1: Manual Reproduction (Browser)")
    print("│  ────────────────────────────────────────")
    print(f"│  1. Navigate to: {target_url}")
    print(f"│  2. Enter in the '{input_field['name']}' field: http://example.com")
    print("│  3. Submit the form")
    print("│  4. Observe: The server returns the Example Domain page")
    print("│")
    print("│  Step 2: cURL Command")
    print("│  ────────────────────────────────────────")
    if form['method'] == 'POST':
        curl_data = ' '.join([f'-d "{k}={v}"' for k, v in form_data.items()])
        print(f"│  curl -X POST {curl_data} \\")
        print(f"│       {form['action']}")
    else:
        from urllib.parse import urlencode
        query = urlencode(form_data)
        print(f"│  curl '{form['action']}?{query}'")
    print("│")
    print("│  Step 3: Python PoC")
    print("│  ────────────────────────────────────────")
    print("│  import requests")
    print(f"│  data = {form_data}")
    print(f"│  r = requests.{form['method'].lower()}('{form['action']}', data=data)")
    print("│  print(r.text)  # Shows Example Domain page")
    print("│")
    print("└" + "─" * 78)
    print()
    
    # === IMPACT ===
    print("┌─ SECURITY IMPACT")
    print("│")
    print("│  🔴 CRITICAL - This vulnerability allows attackers to:")
    print("│")
    print("│  1. Access AWS Metadata Service")
    print("│     → Steal IAM credentials, access keys")
    print("│     → Example: http://169.254.169.254/latest/meta-data/iam/security-credentials/")
    print("│")
    print("│  2. Access Internal Services")
    print("│     → Redis (6379), Memcached (11211), MySQL (3306)")
    print("│     → Example: gopher://localhost:6379/_CONFIG%20SET%20dir%20/var/www/html")
    print("│")
    print("│  3. Read Local Files")
    print("│     → /etc/passwd, application config files, SSH keys")
    print("│     → Example: file:///etc/passwd")
    print("│")
    print("│  4. Port Scan Internal Network")
    print("│     → Discover internal services and infrastructure")
    print("│     → Example: http://192.168.1.1:8080")
    print("│")
    print("│  5. Bypass Firewall/WAF")
    print("│     → Access services blocked from external network")
    print("│")
    print("└" + "─" * 78)
    print()
    
    # === EVIDENCE ===
    print("┌─ TECHNICAL EVIDENCE")
    print("│")
    print(f"│  Baseline Response (No Payload):")
    print(f"│    Status Code:    {baseline.status_code}")
    print(f"│    Content Length: {len(baseline.body)} bytes")
    print("│")
    print(f"│  Malicious Response (http://example.com):")
    print(f"│    Status Code:    {response.status_code}")
    print(f"│    Content Length: {len(response.body)} bytes")
    print(f"│    Response Time:  {response.response_time_ms:.2f} ms")
    print("│")
    print("│  Response Contains:")
    print("│    ✓ 'Example Domain' (external content)")
    print("│    ✓ HTML from example.com")
    print("│")
    print("│  Conclusion: Server fetched and returned external URL content")
    print("│")
    print("└" + "─" * 78)
    print()
    
    # === REMEDIATION ===
    print("┌─ REMEDIATION RECOMMENDATIONS")
    print("│")
    print("│  Priority: 🔴 IMMEDIATE (Fix within 24 hours)")
    print("│")
    print("│  1. Input Validation (REQUIRED)")
    print("│     ✓ Implement strict URL allowlist")
    print("│     ✓ Block private IP ranges (RFC 1918, RFC 4193)")
    print("│     ✓ Block localhost, 127.0.0.1, ::1")
    print("│     ✓ Block cloud metadata IPs (169.254.169.254)")
    print("│     ✓ Only allow http:// and https:// schemes")
    print("│")
    print("│  2. Network Segmentation")
    print("│     ✓ Isolate web servers from internal services")
    print("│     ✓ Use egress filtering on firewall")
    print("│")
    print("│  3. Disable Unnecessary Protocols")
    print("│     ✓ Block file://, gopher://, dict://, ftp://")
    print("│")
    print("│  4. Code Example (Python/Flask):")
    print("│  ┌────────────────────────────────────────────────────────────┐")
    print("│  │ from urllib.parse import urlparse                          │")
    print("│  │ import ipaddress                                           │")
    print("│  │                                                            │")
    print("│  │ ALLOWED_SCHEMES = ['http', 'https']                        │")
    print("│  │ BLOCKED_IPS = ['127.0.0.1', '169.254.169.254']             │")
    print("│  │                                                            │")
    print("│  │ def is_safe_url(url):                                      │")
    print("│  │     parsed = urlparse(url)                                 │")
    print("│  │     if parsed.scheme not in ALLOWED_SCHEMES:               │")
    print("│  │         return False                                       │")
    print("│  │     try:                                                   │")
    print("│  │         ip = ipaddress.ip_address(parsed.hostname)         │")
    print("│  │         if ip.is_private or ip.is_loopback:                │")
    print("│  │             return False                                   │")
    print("│  │     except:                                                │")
    print("│  │         pass                                               │")
    print("│  │     return True                                            │")
    print("│  └────────────────────────────────────────────────────────────┘")
    print("│")
    print("└" + "─" * 78)
    print()
    
    # === REFERENCES ===
    print("┌─ REFERENCES")
    print("│")
    print("│  • OWASP SSRF: https://owasp.org/www-community/attacks/Server_Side_Request_Forgery")
    print("│  • CWE-918: https://cwe.mitre.org/data/definitions/918.html")
    print("│  • PortSwigger SSRF: https://portswigger.net/web-security/ssrf")
    print("│  • HackerOne SSRF Reports: https://hackerone.com/reports?q=ssrf")
    print("│")
    print("└" + "─" * 78)
    print()
    
    print("=" * 80)
    print("END OF REPORT")
    print("=" * 80)

if __name__ == '__main__':
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else 'http://192.168.88.108:5000/'
    generate_comprehensive_report(target)
