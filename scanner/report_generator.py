"""
Report Generator Module

Generates security reports from vulnerability scan results.
"""

from datetime import datetime
import json
import csv


class ReportGenerator:
    """Generates security reports from scan results."""

    def __init__(self):
        """Initialize report generator."""
        self.reports = []

    def generate_report(self, scan_results):
        """
        Generate comprehensive report.

        Args:
            scan_results (dict): Scan results

        Returns:
            dict: Report
        """
        report = {
            "report_time": datetime.now().isoformat(),
            "scan_results": scan_results,
            "risk_score": self._calculate_risk_score(scan_results),
        }

        self.reports.append(report)
        return report

    def _calculate_risk_score(self, scan_results):
        """
        Calculate risk score (0-100).

        Args:
            scan_results (dict): Scan results

        Returns:
            float: Risk score
        """
        critical = scan_results.get("critical", 0)
        high = scan_results.get("high", 0)
        medium = scan_results.get("medium", 0)

        score = (critical * 40) + (high * 20) + (medium * 5)
        return min(score, 100.0)

    def print_report(self, scan_results):
        """
        Print formatted report.

        Args:
            scan_results (dict): Scan results
        """
        print("\n" + "=" * 80)
        print("WEB APPLICATION SECURITY SCAN REPORT")
        print("=" * 80)

        print(f"\nScan Time: {scan_results.get('scan_time')}")
        print(f"Target URL: {scan_results.get('target_url')}")

        # Vulnerability Summary
        print(f"\nVULNERABILITY SUMMARY")
        print(f"  Total Vulnerabilities: {scan_results.get('total_vulnerabilities', 0)}")
        print(f"  - Critical: {scan_results.get('critical', 0)}")
        print(f"  - High: {scan_results.get('high', 0)}")
        print(f"  - Medium: {scan_results.get('medium', 0)}")
        print(f"  - Low: {scan_results.get('low', 0)}")

        # Risk Score
        risk_score = self._calculate_risk_score(scan_results)
        risk_level = self._get_risk_level(risk_score)
        print(f"\nRISK LEVEL: {risk_level} (Score: {risk_score:.1f}/100)")

        # Detailed Vulnerabilities
        vulns = scan_results.get("vulnerabilities", [])
        if vulns:
            print(f"\nDETAILED VULNERABILITIES ({len(vulns)} total)")
            print("-" * 80)

            for vuln in vulns[:15]:
                severity = vuln.get("severity")
                vuln_type = vuln.get("type").upper()

                print(f"\n[{severity}] {vuln_type}")
                print(f"  Description: {vuln.get('description')}")
                print(f"  Recommendation: {vuln.get('recommendation')}")

                if vuln.get("url"):
                    print(f"  URL: {vuln.get('url')}")

            if len(vulns) > 15:
                print(f"\n... and {len(vulns) - 15} more vulnerabilities")

        print("\n" + "=" * 80)

    def _get_risk_level(self, risk_score):
        """Get risk level from score."""
        if risk_score >= 80:
            return "CRITICAL"
        elif risk_score >= 60:
            return "HIGH"
        elif risk_score >= 40:
            return "MEDIUM"
        elif risk_score >= 20:
            return "LOW"
        else:
            return "MINIMAL"

    def export_json(self, filename, scan_results):
        """
        Export report to JSON.

        Args:
            filename (str): Output filename
            scan_results (dict): Scan results
        """
        report = self.generate_report(scan_results)

        with open(filename, "w") as f:
            json.dump(report, f, indent=2)

        print(f"[+] Report exported to {filename}")

    def export_csv(self, filename, vulnerabilities):
        """
        Export vulnerabilities to CSV.

        Args:
            filename (str): Output filename
            vulnerabilities (list): Vulnerability list
        """
        if not vulnerabilities:
            print("[!] No vulnerabilities to export")
            return

        fieldnames = [
            "timestamp",
            "type",
            "severity",
            "url",
            "description",
            "recommendation",
        ]

        with open(filename, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            for vuln in vulnerabilities:
                row = {field: vuln.get(field, "") for field in fieldnames}
                writer.writerow(row)

        print(f"[+] Vulnerabilities exported to {filename}")
