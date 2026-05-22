"""
Web Application Security Scanner

A comprehensive Python-based web application security scanner for detecting
vulnerabilities like SQL injection, XSS, CSRF, and more.
"""

from .http_client import HTTPClient
from .vulnerability_scanner import VulnerabilityScanner
from .report_generator import ReportGenerator

__version__ = "1.0.0"
__author__ = "Mitchelle Omondi"

__all__ = [
    "HTTPClient",
    "VulnerabilityScanner",
    "ReportGenerator",
]
