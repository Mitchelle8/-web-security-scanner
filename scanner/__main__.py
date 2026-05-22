"""
Web Application Security Scanner - CLI Entry Point

Command-line interface for scanning web applications.
"""

import argparse
import sys
from .vulnerability_scanner import VulnerabilityScanner
from .report_generator import ReportGenerator


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description="Web Application Security Scanner - Detect web vulnerabilities",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan a website
  python -m scanner -u https://example.com

  # Generate JSON report
  python -m scanner -u https://example.com --output report.json

  # Export vulnerabilities to CSV
  python -m scanner -u https://example.com --vulnerabilities vulns.csv

  # Verbose output
  python -m scanner -u https://example.com --verbose

  # Custom timeout
  python -m scanner -u https://example.com --timeout 30
        """,
    )

    parser.add_argument(
        "-u",
        "--url",
        required=True,
        help="Target URL to scan",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Output JSON report filename",
        default=None,
    )
    parser.add_argument(
        "-v",
        "--vulnerabilities",
        help="Export vulnerabilities to CSV filename",
        default=None,
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Verbose output",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Request timeout in seconds (default: 10)",
    )

    args = parser.parse_args()

    print("[*] Web Application Security Scanner")
    print("[*] Version 1.0.0")
    print("[*] Starting security scan...\n")

    # Initialize components
    scanner = VulnerabilityScanner(timeout=args.timeout)
    report_gen = ReportGenerator()

    try:
        # Validate URL
        url = args.url
        if not url.startswith(("http://", "https://")):
            url = f"https://{url}"

        print(f"[*] Target: {url}")
        print(f"[*] Timeout: {args.timeout}s\n")

        # Perform scan
        print("[*] Scanning for vulnerabilities...\n")
        scan_results = scanner.scan_url(url)

        # Print report
        report_gen.print_report(scan_results)

        # Export reports if requested
        if args.output:
            report_gen.export_json(args.output, scan_results)

        if args.vulnerabilities:
            report_gen.export_csv(
                args.vulnerabilities,
                scan_results.get("vulnerabilities", []),
            )

        print(f"\n[+] Scan complete!")
        print(
            f"[+] Total vulnerabilities: {scan_results.get('total_vulnerabilities', 0)}"
        )

    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"[!] Error: {str(e)}")
        if args.verbose:
            import traceback

            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
