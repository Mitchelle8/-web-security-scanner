"""
HTTP Client Module

Handles HTTP/HTTPS requests for web application scanning.
"""

import urllib.request
import urllib.parse
import urllib.error
import ssl
import json
from datetime import datetime


class HTTPClient:
    """HTTP client for web scanning."""

    def __init__(self, timeout=10, verify_ssl=False):
        """
        Initialize HTTP client.

        Args:
            timeout (int): Request timeout in seconds
            verify_ssl (bool): Verify SSL certificates
        """
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.requests = []
        self.responses = []

        # Disable SSL verification if needed
        if not verify_ssl:
            ssl._create_default_https_context = ssl._create_unverified_context

    def get(self, url, headers=None):
        """
        Make GET request.

        Args:
            url (str): Target URL
            headers (dict): HTTP headers

        Returns:
            dict: Response data
        """
        return self._make_request(url, method="GET", headers=headers)

    def post(self, url, data=None, headers=None):
        """
        Make POST request.

        Args:
            url (str): Target URL
            data (dict): POST data
            headers (dict): HTTP headers

        Returns:
            dict: Response data
        """
        return self._make_request(url, method="POST", data=data, headers=headers)

    def _make_request(self, url, method="GET", data=None, headers=None):
        """
        Make HTTP request.

        Args:
            url (str): Target URL
            method (str): HTTP method
            data (dict): Request data
            headers (dict): HTTP headers

        Returns:
            dict: Response data
        """
        try:
            # Prepare headers
            if headers is None:
                headers = {}

            headers.setdefault(
                "User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            )

            # Prepare request
            if data and method == "POST":
                data = urllib.parse.urlencode(data).encode("utf-8")

            req = urllib.request.Request(url, data=data, headers=headers, method=method)

            # Make request
            start_time = datetime.now()
            response = urllib.request.urlopen(req, timeout=self.timeout)
            end_time = datetime.now()

            # Read response
            response_data = response.read().decode("utf-8", errors="ignore")
            response_headers = dict(response.headers)
            status_code = response.status

            request_info = {
                "url": url,
                "method": method,
                "headers": headers,
                "timestamp": start_time.isoformat(),
                "response_time_ms": int((end_time - start_time).total_seconds() * 1000),
            }

            response_info = {
                "status_code": status_code,
                "headers": response_headers,
                "body": response_data,
                "size": len(response_data),
            }

            self.requests.append(request_info)
            self.responses.append(response_info)

            return {
                "success": True,
                "status_code": status_code,
                "headers": response_headers,
                "body": response_data,
                "size": len(response_data),
                "response_time_ms": int((end_time - start_time).total_seconds() * 1000),
            }

        except urllib.error.HTTPError as e:
            response_data = e.read().decode("utf-8", errors="ignore")
            return {
                "success": False,
                "status_code": e.code,
                "headers": dict(e.headers),
                "body": response_data,
                "error": str(e),
            }

        except Exception as e:
            return {
                "success": False,
                "error": str(e),
            }

    def get_cookies(self, response_headers):
        """
        Extract cookies from response headers.

        Args:
            response_headers (dict): Response headers

        Returns:
            list: List of cookies
        """
        cookies = []
        for key, value in response_headers.items():
            if key.lower() == "set-cookie":
                cookies.append(value)
        return cookies

    def get_security_headers(self, response_headers):
        """
        Extract security headers from response.

        Args:
            response_headers (dict): Response headers

        Returns:
            dict: Security headers
        """
        security_headers = {}
        important_headers = [
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "strict-transport-security",
            "x-xss-protection",
            "referrer-policy",
            "permissions-policy",
        ]

        for header in important_headers:
            for key, value in response_headers.items():
                if key.lower() == header:
                    security_headers[header] = value
                    break

        return security_headers

    def get_statistics(self):
        """Get request/response statistics."""
        if not self.responses:
            return {}

        response_times = [r.get("response_time_ms", 0) for r in self.requests if r.get("response_time_ms")]
        sizes = [r.get("size", 0) for r in self.responses]

        return {
            "total_requests": len(self.requests),
            "avg_response_time_ms": sum(response_times) / len(response_times) if response_times else 0,
            "total_data_transferred": sum(sizes),
        }
