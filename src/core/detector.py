from typing import List, Generator, Dict, Any
from dataclasses import dataclass
from .requester import Requester, ResponseMetrics
from .differential import DifferentialAnalyzer, DifferentialSignal
from ..payloads.mutator import PayloadMutator, Payload

@dataclass
class Finding:
    target_url: str
    payload: Payload
    confidence: str # HIGH, MEDIUM, LOW
    signals: List[DifferentialSignal]
    baseline_metrics: ResponseMetrics
    mutation_metrics: ResponseMetrics
    vulnerability_type: str = "Unknown" # NEW: Full Read, Blind, Error
    poc_command: str = "" # NEW: Curl command

class Detector:
    def __init__(self, use_internal: bool = False, use_metadata: bool = False,
                 use_schemes: bool = False, use_bypass: bool = False, custom_payloads_file: str = None):
        self.requester = Requester()
        self.analyzer = DifferentialAnalyzer()
        self.mutator = PayloadMutator()
        self.use_internal = use_internal
        self.use_metadata = use_metadata
        self.use_schemes = use_schemes
        self.use_bypass = use_bypass
        self.custom_payloads_file = custom_payloads_file

    COMMON_SSRF_PARAMS = [
        'url', 'target', 'dest', 'redirect', 'uri', 'path', 'continue', 'url_callback', 'next', 'data',
        'site', 'html', 'val', 'validate', 'domain', 'callback', 'return', 'page', 'feed', 'host', 
        'port', 'to', 'out', 'view', 'file'
    ]

    COMMON_SSRF_PATHS = [
        'fetch', 'proxy', 'retrieve', 'load', 'submit', 'checker', 'validate', 'endpoint', 'analyze',
        'transcode', 'service', 'url', 'open', 'image', 'avatar', 'upload', 'link',
        'api/fetch', 'api/proxy', 'api/retrieve', 'api/load', 'api/submit', 'api/check-status', 'api/proxy-image',
        'api/webhook-test', 'api/callback'
    ]

    def scan(self, url: str, method: str = "GET", headers: Dict = None, body: Any = None, verbose: bool = True, progress_callback=None) -> Generator[Finding, None, None]:
        from urllib.parse import urlparse, urljoin

        # 0. Endpoint Discovery (Path Fuzzing)
        # If user provides a root URL (e.g. http://example.com or http://example.com/), 
        # we should also try common SSRF paths.
        
        parsed = urlparse(url)
        target_urls = [url] # Always test the user provided URL first
        
        if parsed.path == "" or parsed.path == "/":
            for path in self.COMMON_SSRF_PATHS:
                # Construct http://example.com/path
                # Use urljoin to handle slashes correctly
                new_target = urljoin(url if url.endswith('/') else url + '/', path)
                target_urls.append(new_target)
        
        # Calculate Total Steps for Progress Bar
        # Get Payloads count first (without mutating self state if possible, but Mutator is stateless)
        # We need to know payload count to estimate progress
        temp_payloads = self.mutator.get_payloads(
            self.use_internal, self.use_metadata, self.use_schemes, self.use_bypass
        )
        if self.custom_payloads_file:
            temp_payloads.extend(self.mutator.load_custom_list(self.custom_payloads_file))
        
        total_payloads = len(temp_payloads)
        total_targets = len(target_urls)
        
        # Heuristic for progress: 
        # Total Requests ~= Targets * Payloads * (1 if params else 25 common params)
        # This is an estimation because some targets might have params and others might not
        # But commonly we check strict replacement.
        # We'll update 'current_steps' counter as we go.
        
        # Assumption: Most scans are bare URLs (Discovery) or specific Params (Injection)
        # We'll assume average case for progress bar
        estimated_total = total_targets * total_payloads 
        if not parsed.query:
             # If root URL has no query, we fuzz 25 params per payload
             estimated_total *= len(self.COMMON_SSRF_PARAMS)
        
        current_step = 0

        # Iterate over all Candidate Endpoints (User provided + Discovered)
        for target_url in target_urls:
            
            # 1. Baseline Request
            # Use provided context for baseline
            baseline = self.requester.send_request(target_url, method=method, headers=headers, data=body)
            
            # 2. Baseline Analysis (Check if input is ALREADY vulnerable)
            baseline_signals = self.analyzer.analyze_content(baseline)
            if baseline_signals:
                yield Finding(
                    target_url=target_url,
                    payload=Payload(value="Original Input", category="BASELINE", description="User-Provided URL"),
                    confidence="HIGH",
                    signals=baseline_signals,
                    baseline_metrics=baseline,
                    mutation_metrics=baseline, # Same as baseline
                    vulnerability_type="Baseline Critical (User-Provided Exploit)",
                    poc_command=self._generate_poc(target_url, method, headers, body)
                )
            
            # 2.5. Form Discovery (HTML Form Parsing)
            # If baseline response is HTML, extract forms and test their inputs
            forms = []
            if baseline.body and baseline.headers.get('Content-Type', '').startswith('text/html'):
                forms = self._extract_forms(baseline.body, target_url)
            
            # Get Payloads
            payloads = self.mutator.get_payloads(
                self.use_internal, self.use_metadata, self.use_schemes, self.use_bypass
            )
            
            # Append Custom Payloads if provided
            if self.custom_payloads_file:
                custom = self.mutator.load_custom_list(self.custom_payloads_file)
                payloads.extend(custom)
            
            # 3. Form-Based Testing (if forms found)
            for form in forms:
                for input_field in form['inputs']:
                    # Skip non-text inputs (submit, hidden, etc.)
                    if input_field['type'] not in ['text', 'url', 'search', '']:
                        continue
                    
                    for payload in payloads:
                        # Build form data with injected payload
                        form_data = {}
                        for inp in form['inputs']:
                            if inp['name'] == input_field['name']:
                                form_data[inp['name']] = payload.value
                            else:
                                form_data[inp['name']] = inp['value'] or ''
                        
                        # Submit form with injected payload
                        if form['method'] == 'POST':
                            if progress_callback:
                                current_step += 1
                                progress_callback(current_step, estimated_total)

                            mutation_response = self.requester.send_request(
                                form['action'], 
                                method='POST', 
                                headers=headers, 
                                data=form_data
                            )
                        else:  # GET
                            # Build URL with query params
                            from urllib.parse import urlencode
                            query_string = urlencode(form_data)
                            injected_url = f"{form['action']}?{query_string}"
                            if progress_callback:
                                current_step += 1
                                progress_callback(current_step, estimated_total)

                            mutation_response = self.requester.send_request(
                                injected_url, 
                                method='GET', 
                                headers=headers
                            )
                        
                        signals = self.analyzer.compare(baseline, mutation_response)
                        confidence = self.analyzer.calculate_confidence(signals)
                        
                        if confidence != "NONE":
                            vuln_type = self._classify_vulnerability(signals)
                            poc = self._generate_poc(
                                form['action'], 
                                form['method'], 
                                headers, 
                                form_data if form['method'] == 'POST' else None
                            )
                            
                            yield Finding(
                                target_url=f"{form['action']} (Form Input: {input_field['name']})",
                                payload=payload,
                                confidence=confidence,
                                signals=signals,
                                baseline_metrics=baseline,
                                mutation_metrics=mutation_response,
                                vulnerability_type=vuln_type,
                                poc_command=poc
                            )
            
            # 4. Parameter Discovery & Injection
            for payload in payloads:
                # 3. Parameter Discovery & Injection
                # Generate a list of candidate URLs (either strict replacement OR fuzzing common params)
                injected_urls = self._generate_injections(target_url, payload.value)
                
                for injected_url in injected_urls:
                    if injected_url == target_url:
                        continue # No injection occurred
                    
                    if progress_callback:
                        current_step += 1
                        progress_callback(current_step, estimated_total)

                    # Send mutation with SAME context (method, headers) but new URL
                    mutation_response = self.requester.send_request(injected_url, method=method, headers=headers, data=body)
                    
                    signals = self.analyzer.compare(baseline, mutation_response)
                    confidence = self.analyzer.calculate_confidence(signals)
                    
                    if confidence != "NONE":
                        # Classify and Generate PoC
                        vuln_type = self._classify_vulnerability(signals)
                        poc = self._generate_poc(injected_url, method, headers, body)
                        
                        yield Finding(
                            target_url=injected_url, # Return the ACTUAL Fuzzed URL
                            payload=payload,
                            confidence=confidence,
                            signals=signals,
                            baseline_metrics=baseline,
                            mutation_metrics=mutation_response,
                            vulnerability_type=vuln_type,
                            poc_command=poc
                        )

            # 5. JSON POST Discovery (Blind API Fuzzing)
            # Try to send JSON body to this endpoint
            # We do this for ALL endpoints because APIs often hide behind standard paths
            for payload in payloads:
                json_bodies = self._generate_json_injections(payload.value)
                
                for json_body in json_bodies:
                    if progress_callback:
                        current_step += 1
                        progress_callback(current_step, estimated_total)

                    import json
                    json_str = json.dumps(json_body)
                    
                    # POST request with JSON
                    mutation_response = self.requester.send_request(
                        target_url, 
                        method="POST", 
                        headers={"Content-Type": "application/json"},
                        data=json_str
                    )
                    
                    signals = self.analyzer.compare(baseline, mutation_response)
                    confidence = self.analyzer.calculate_confidence(signals)
                    
                    if confidence != "NONE":
                        vuln_type = self._classify_vulnerability(signals)
                        # Append (JSON) to type to distinguish
                        vuln_type += " (JSON POST)"
                        
                        # Generate curl with JSON
                        cmd = f"curl -X POST '{target_url}' -H 'Content-Type: application/json' -d '{json_str}'"
                        
                        yield Finding(
                            target_url=f"{target_url} (JSON Body)",
                            payload=payload,
                            confidence=confidence,
                            signals=signals,
                            baseline_metrics=baseline,
                            mutation_metrics=mutation_response,
                            vulnerability_type=vuln_type,
                            poc_command=cmd
                        )

    def _classify_vulnerability(self, signals: List[DifferentialSignal]) -> str:
        """Determines the type of SSRF based on signals."""
        types = [s.signal_type for s in signals]
        
        if "CONTENT" in types:
            return "Full Read (Sensitive Data)"
        if "STATUS" in types:
            # If status became 200, it's likely a full response or open port
            for s in signals:
                if "200" in s.description and "STATUS" in s.signal_type:
                    return "Full Read (Status 200)"
            return "Status-Based"
        if "ERROR" in types:
            return "Error-Based"
        if "TIMING" in types:
            return "Blind (Time-Based)"
        
        return "Behavioral Mismatch"

    def _generate_poc(self, url: str, method: str, headers: Dict, body: Any) -> str:
        """Generates a reproducible curl command."""
        command = [f"curl -X {method} '{url}'"]
        
        if headers:
            for k, v in headers.items():
                command.append(f"-H '{k}: {v}'")
        
        if body:
            command.append(f"-d '{body}'")
            
        return " ".join(command)

    def _generate_injections(self, url: str, payload_value: str) -> List[str]:
        """
        Generates a list of injected URLs.
        - If URL has params: Returns [url_with_params_replaced]
        - If URL has NO params: Returns [url?p1=payload, url?p2=payload...] for common params.
        """
        from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
        
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        injections = []
        
        if params:
            # Scenario A: User provided parameters (Targeted Mode)
            # Try to inject into known specific targets first, or last param
            targets = ['url', 'link', 'target', 'source', 'dest', 'redirect', 'image', 'u', 'callback', 'webhook']
            injected = False
            new_params = params.copy()
            
            # Injection Strategy 1: Replace known sensitive params
            for key in new_params:
                if key.lower() in targets:
                    new_params[key] = [payload_value]
                    injected = True
            
            # Injection Strategy 2: If no known targets, inject into the last parameter
            if not injected and new_params:
                last_key = list(new_params.keys())[-1]
                new_params[last_key] = [payload_value]
                injected = True
            
            if injected:
                new_query = urlencode(new_params, doseq=True)
                full_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))
                injections.append(full_url)
                
        else:
            # Scenario B: No parameters (Discovery Mode)
            # Fuzz ALL common parameters
            base_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, "", parsed.fragment))
            for param in self.COMMON_SSRF_PARAMS:
                # Construct: http://host/path?param=payload
                # We interpret the payload as a value
                # Simple append
                if "?" in base_url:
                     # Should not happen if params is empty, but just in case
                     candidate = f"{base_url}&{param}={payload_value}"
                else:
                     candidate = f"{base_url}?{param}={payload_value}"
                injections.append(candidate)
        
        return injections

    def _generate_json_injections(self, payload_value: str) -> List[Dict]:
        """Generates common JSON bodies for SSRF"""
        # Limit to most common JSON keys for SSRF to avoid scanning explosion
        keys = ['url', 'target', 'webhook', 'callback', 'dest', 'uri']
        injections = []
        for key in keys:
             injections.append({key: payload_value})
        return injections

    def _extract_forms(self, html_content: str, base_url: str) -> List[Dict[str, Any]]:
        """
        Extracts all forms from HTML content.
        Returns: List of dicts with keys: action, method, inputs
        """
        try:
            from bs4 import BeautifulSoup
        except ImportError:
            return []  # Silently skip if BeautifulSoup not installed
        
        from urllib.parse import urljoin
        
        forms = []
        soup = BeautifulSoup(html_content, 'lxml')
        
        for form in soup.find_all('form'):
            action = form.get('action', '')
            # If action is empty or relative, resolve it against base_url
            if not action:
                action = base_url
            else:
                action = urljoin(base_url, action)
            
            method = form.get('method', 'GET').upper()
            
            # Extract all input fields with a name attribute
            inputs = []
            for input_tag in form.find_all('input'):
                input_name = input_tag.get('name')
                if input_name:
                    inputs.append({
                        'name': input_name,
                        'type': input_tag.get('type', 'text'),
                        'value': input_tag.get('value', '')
                    })
            
            if inputs:  # Only add forms that have input fields
                forms.append({
                    'action': action,
                    'method': method,
                    'inputs': inputs
                })
        
        return forms

