# Web Application Security Scanner

A comprehensive Python-based web application security scanner for detecting vulnerabilities like SQL injection, XSS, CSRF, missing security headers, and more. Designed for security professionals and developers to identify and remediate web application security issues.

## Features

### Vulnerability Detection
- **SQL Injection** - Detects SQL injection vulnerabilities
- **Cross-Site Scripting (XSS)** - Identifies XSS vulnerabilities
- **CSRF Protection** - Checks for CSRF token implementation
- **Security Headers** - Validates security header presence
- **Cookie Security** - Checks cookie security attributes
- **SSL/HTTPS** - Verifies HTTPS implementation
- **Directory Listing** - Detects enabled directory listing
- **Debug Mode** - Identifies enabled debug mode

### Security Analysis
- **Response Analysis** - Analyzes HTTP responses for vulnerabilities
- **Header Validation** - Checks for required security headers
- **Cookie Analysis** - Validates cookie security flags
- **Error Analysis** - Detects information disclosure via errors
- **Risk Scoring** - Calculates overall risk score

### Reporting & Export
- Real-time console reporting
- JSON export for programmatic analysis
- CSV export for spreadsheet analysis
- Risk scoring and severity classification
- Detailed remediation recommendations

## Installation

### Prerequisites
- Python 3.8+
- No external dependencies required (uses Python standard library)

### Setup

1. **Clone the repository**
```bash
git clone https://github.com/Mitchelle8/web-security-scanner.git
cd web-security-scanner
```

2. **Create virtual environment**
```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. **Install dependencies** (optional)
```bash
pip install -r requirements.txt
```

## Usage

### Basic Usage

Scan a website:
```bash
python -m scanner -u https://example.com
```

Scan with custom timeout:
```bash
python -m scanner -u https://example.com --timeout 30
```

### Advanced Usage

**Generate JSON report:**
```bash
python -m scanner -u https://example.com --output report.json
```

**Export vulnerabilities to CSV:**
```bash
python -m scanner -u https://example.com --vulnerabilities vulns.csv
```

**Verbose output:**
```bash
python -m scanner -u https://example.com --verbose
```

**Full report with exports:**
```bash
python -m scanner -u https://example.com --output report.json --vulnerabilities vulns.csv --verbose
```

## Command-Line Options

| Option | Short | Description |
|--------|-------|-------------|
| `--url` | `-u` | Target URL to scan (required) |
| `--output` | `-o` | Output JSON report filename |
| `--vulnerabilities` | `-v` | Export vulnerabilities to CSV filename |
| `--verbose` | | Verbose output |
| `--timeout` | | Request timeout in seconds (default: 10) |

## Vulnerability Detection Methods

### SQL Injection
- **Payloads:** OR conditions, UNION SELECT, comment sequences
- **Severity:** CRITICAL
- **Detection:** SQL error messages in response
- **Remediation:** Use parameterized queries, input validation

### Cross-Site Scripting (XSS)
- **Payloads:** Script tags, event handlers, SVG vectors
- **Severity:** HIGH
- **Detection:** Payload reflection in response
- **Remediation:** Output encoding, Content Security Policy

### CSRF Protection
- **Check:** CSRF token presence in forms
- **Severity:** HIGH
- **Detection:** Missing CSRF token indicators
- **Remediation:** Implement CSRF tokens in all forms

### Security Headers
- **Content-Security-Policy** - Prevents inline scripts
- **X-Frame-Options** - Prevents clickjacking
- **X-Content-Type-Options** - Prevents MIME sniffing
- **Strict-Transport-Security** - Enforces HTTPS
- **X-XSS-Protection** - Browser XSS protection

### Cookie Security
- **Secure Flag** - Transmit over HTTPS only
- **HttpOnly Flag** - Prevent JavaScript access
- **SameSite Attribute** - CSRF protection
- **Severity:** MEDIUM
- **Remediation:** Add security flags to cookies

### SSL/HTTPS
- **Check:** HTTPS implementation
- **Severity:** HIGH
- **Detection:** HTTP-only URLs
- **Remediation:** Implement HTTPS with valid certificate

### Directory Listing
- **Check:** Directory listing enabled
- **Severity:** MEDIUM
- **Detection:** "Index of" in response
- **Remediation:** Disable directory listing on web server

### Debug Mode
- **Check:** Debug mode indicators
- **Severity:** HIGH
- **Detection:** Stack traces, exceptions in response
- **Remediation:** Disable debug mode in production

## Real-World Examples

### Scan E-Commerce Site
```bash
python -m scanner -u https://shop.example.com --output ecommerce_scan.json --vulnerabilities ecommerce_vulns.csv
```

### Scan API Endpoint
```bash
python -m scanner -u https://api.example.com/v1 --timeout 20 --verbose
```

### Scan Multiple Sites
```bash
for site in example1.com example2.com example3.com; do
  python -m scanner -u https://$site --output ${site}_report.json
done
```

### Generate Compliance Report
```bash
python -m scanner -u https://example.com --output compliance_report.json --vulnerabilities compliance_issues.csv
```

## Programmatic Usage

### Example 1: Basic Scanning

```python
from scanner import VulnerabilityScanner, ReportGenerator

# Initialize scanner
scanner = VulnerabilityScanner(timeout=10)

# Perform scan
results = scanner.scan_url("https://example.com")

# Generate report
report_gen = ReportGenerator()
report_gen.print_report(results)
```

### Example 2: Export Results

```python
from scanner import VulnerabilityScanner, ReportGenerator

scanner = VulnerabilityScanner()
results = scanner.scan_url("https://example.com")

report_gen = ReportGenerator()
report_gen.export_json("report.json", results)
report_gen.export_csv("vulnerabilities.csv", results.get("vulnerabilities", []))
```

### Example 3: Custom Analysis

```python
from scanner import VulnerabilityScanner

scanner = VulnerabilityScanner()
results = scanner.scan_url("https://example.com")

# Analyze results
critical_vulns = [v for v in results["vulnerabilities"] if v["severity"] == "CRITICAL"]
high_vulns = [v for v in results["vulnerabilities"] if v["severity"] == "HIGH"]

print(f"Critical vulnerabilities: {len(critical_vulns)}")
print(f"High vulnerabilities: {len(high_vulns)}")

for vuln in critical_vulns:
    print(f"  - {vuln['type']}: {vuln['description']}")
```

## Output Examples

### Console Report
```
================================================================================
WEB APPLICATION SECURITY SCAN REPORT
================================================================================

Scan Time: 2026-05-22T14:30:45.123456
Target URL: https://example.com

VULNERABILITY SUMMARY
  Total Vulnerabilities: 8
  - Critical: 1
  - High: 3
  - Medium: 3
  - Low: 1

RISK LEVEL: HIGH (Score: 65.0/100)

DETAILED VULNERABILITIES (8 total)
...
```

### JSON Report
```json
{
  "report_time": "2026-05-22T14:30:45.123456",
  "scan_results": {
    "scan_time": "2026-05-22T14:30:40.123456",
    "target_url": "https://example.com",
    "total_vulnerabilities": 8,
    "critical": 1,
    "high": 3,
    "medium": 3,
    "low": 1,
    "vulnerabilities": [...]
  },
  "risk_score": 65.0
}
```

## Architecture

```
HTTPClient
    ├→ GET Requests
    ├→ POST Requests
    ├→ Header Analysis
    └→ Cookie Extraction

VulnerabilityScanner
    ├→ Security Header Check
    ├→ SQL Injection Detection
    ├→ XSS Detection
    ├→ CSRF Protection Check
    ├→ Cookie Security Check
    ├→ SSL Certificate Check
    ├→ Directory Listing Check
    └→ Debug Mode Check

ReportGenerator
    ├→ Console Reports
    ├→ JSON Export
    └→ CSV Export
```

## Performance

- **Scan Speed:** 1-5 seconds per URL (depending on response time)
- **Memory:** Minimal memory footprint
- **Scalability:** Suitable for single URL or batch scanning

## Limitations

- **Scope:** Single URL scanning (not full site crawling)
- **JavaScript:** Does not execute JavaScript
- **Authentication:** Basic HTTP scanning without authentication
- **Rate Limiting:** No built-in rate limiting

## Troubleshooting

### Error: "Connection refused"
**Solution:** Ensure the target URL is accessible
```bash
python -m scanner -u https://example.com --timeout 30
```

### Error: "SSL certificate verification failed"
**Solution:** Scanner disables SSL verification by default
```bash
python -m scanner -u https://example.com --verbose
```

### Slow Scan
**Solution:** Increase timeout for slow servers
```bash
python -m scanner -u https://slow-server.com --timeout 60
```

## Security Considerations

✅ **Legitimate Uses:**
- Security testing with authorization
- Vulnerability assessment
- Compliance checking
- Educational purposes
- Penetration testing

❌ **Illegal Uses:**
- Unauthorized scanning
- Malicious vulnerability exploitation
- Denial of service attacks

**Important:** Always obtain proper authorization before scanning websites.

## Legal Disclaimer

This tool is provided for educational and authorized security testing purposes only. Unauthorized access to computer systems is illegal. Always obtain written permission before scanning any website or application.

## Contributing

Contributions are welcome! Please feel free to submit pull requests or open issues for bugs and feature requests.

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Author

**Mitchelle Omondi**
- Email: mchlladhis@gmail.com
- GitHub: [@Mitchelle8](https://github.com/Mitchelle8)

## Disclaimer

This tool is provided for educational and authorized security testing purposes only. Unauthorized scanning is illegal. Always obtain proper authorization before scanning websites.

---

**Repository:** https://github.com/Mitchelle8/web-security-scanner

**Questions?** Check the examples/ directory or open an issue on GitHub.
