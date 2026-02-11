import argparse
import sys
from ..core.detector import Detector
from .utils import print_finding

def main():
    parser = argparse.ArgumentParser(description="SSRF PT Tool - Advanced Exploitation")
    parser.add_argument("--target", help="Target URL to scan")
    parser.add_argument("--tier", type=int, choices=[1, 2, 3], default=1, help="Escalation Tier (2=Internal, 3=Metadata)")
    parser.add_argument("--confirm", action="store_true", help="Explicit confirmation for Tier 3")
    parser.add_argument("--json", action="store_true", help="Output in JSON format")
    args = parser.parse_args()

    # Safety Check for Tier 3
    if args.tier == 3 and not args.confirm:
        print("Error: Tier 3 (Metadata/Container) requires --confirm flag.")
        sys.exit(1)

    target = args.target
    if not target:
        if not sys.stdin.isatty():
             for line in sys.stdin:
                 scan_target(line.strip(), args.tier, args.json)
        else:
            parser.print_help()
            sys.exit(1)
    else:
        scan_target(target, args.tier, args.json)

def scan_target(url: str, tier: int, json_output: bool):
    use_internal = (tier >= 2)
    use_metadata = (tier >= 3)
    
    detector = Detector(use_internal=use_internal, use_metadata=use_metadata)
    
    for finding in detector.scan(url):
        print_finding(finding, "json" if json_output else "text")

if __name__ == "__main__":
    main()
