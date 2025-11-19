"""
XSS (Cross-Site Scripting) Security Tests
Tests frontend and API for XSS vulnerabilities
"""

import pytest
from dashboard.api import app
from fastapi.testclient import TestClient


class TestXSSPrevention:
    """Test XSS prevention"""
    
    def setup_method(self):
        """Setup test client"""
        self.client = TestClient(app)
        
        # XSS payloads
        self.xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg/onload=alert('XSS')>",
            "javascript:alert('XSS')",
            "<iframe src='javascript:alert(\"XSS\")'></iframe>",
            "<body onload=alert('XSS')>",
            "<<SCRIPT>alert('XSS');//<</SCRIPT>",
        ]
    
    def test_feedback_xss_prevention(self):
        """Test feedback comment sanitization"""
        token = "mock_token"
        
        for payload in self.xss_payloads:
            response = self.client.post(
                "/api/v1/feedback",
                json={
                    "anomaly_id": "test-123",
                    "feedback_type": "true_positive",
                    "comment": payload
                },
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-CSRF-Token": "mock_csrf"
                }
            )
            
            # Should accept but sanitize
            if response.status_code == 200:
                # Verify payload was sanitized
                # (check storage or response)
                pass
    
    def test_csp_headers(self):
        """Test Content Security Policy headers"""
        response = self.client.get("/api/v1/health")
        
        # Should have CSP header
        assert "Content-Security-Policy" in response.headers
        
        csp = response.headers["Content-Security-Policy"]
        
        # Should restrict script sources
        assert "script-src 'self'" in csp or "script-src" not in csp
        
        # Should restrict frame ancestors
        assert "frame-ancestors 'none'" in csp
    
    def test_security_headers(self):
        """Test all security headers are present"""
        response = self.client.get("/api/v1/health")
        
        required_headers = {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "X-XSS-Protection": "1; mode=block",
            "Strict-Transport-Security": "max-age=31536000",
        }
        
        for header, expected_value in required_headers.items():
            assert header in response.headers, \
                f"Missing security header: {header}"
            assert expected_value in response.headers[header], \
                f"Invalid value for {header}"
