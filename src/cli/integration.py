import argparse
import sys
import json
from ..core.detector import Detector

def main():
    parser = argparse.ArgumentParser(description="SSRF Integration Tool - Automation Mode")
    parser.add_argument("--json-file", help="Path to JSON task payload file")
    args = parser.parse_args()

    # Read payload
    payload = None
    if args.json_file:
        with open(args.json_file, 'r') as f:
            payload = json.load(f)
    elif not sys.stdin.isatty():
        try:
             payload = json.load(sys.stdin)
        except json.JSONDecodeError:
            print("Error: Invalid JSON on stdin", file=sys.stderr)
            sys.exit(1)
    else:
        parser.print_help()
        sys.exit(1)
        
    process_task(payload)

def process_task(payload: dict):
    # Extract context
    url = payload.get("url")
    method = payload.get("method", "GET")
    headers = payload.get("headers", {})
    body = payload.get("body", "")
    
    if not url:
        print("Error: 'url' field required in payload", file=sys.stderr)
        sys.exit(1)

    # Initialize Detector (Assume Safe Mode + Internal scanning for automation?)
    # Lead didn't specify, but usually automation wants broad coverage.
    # Let's enable internal (Tier 2) but maybe not metadata (Tier 3) without explicit config?
    # For now, let's stick to SAFER defaults (No Metadata) unless configured.
    # We can infer from payload or just start with Safe+Internal.
    detector = Detector(use_internal=True, use_metadata=False)
    
    # Run Scan with Context
    for finding in detector.scan(url, method=method, headers=headers, body=body):
        output = {
            "vulnerability_name": "Server-Side Request Forgery",
            "endpoint": finding.target_url,
            "parameter": "url", # Hardcoded for now as per detector logic
            "payload": finding.payload.value,
            "evidence": {
                "response_status": finding.mutation_metrics.status_code,
                "response_time_ms": int(finding.mutation_metrics.response_time_ms),
                "baseline_time_ms": int(finding.baseline_metrics.response_time_ms),
                "signals": [s.description for s in finding.signals]
            },
            "confidence": finding.confidence
        }
        print(json.dumps(output))

if __name__ == "__main__":
    main()
