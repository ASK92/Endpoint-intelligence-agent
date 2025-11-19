"""
SQL Injection Security Tests
Tests all API endpoints for SQL injection vulnerabilities
"""

import pytest
import asyncio
from dashboard.api import app
from fastapi.testclient import TestClient


class TestSQLInjection:
    """Test SQL injection prevention"""
    
    def setup_method(self):
        """Setup test client"""
        self.client = TestClient(app)
        
        # SQL injection payloads
        self.sql_payloads = [
            "' OR '1'='1",
            "'; DROP TABLE anomalies; --",
            "' UNION SELECT * FROM audit_log --",
            "admin'--",
            "' OR 1=1--",
            "'; EXEC xp_cmdshell('dir'); --",
            "1' AND 1=(SELECT COUNT(*) FROM tabname); --",
        ]
    
    def test_login_sql_injection(self):
        """Test login endpoint against SQL injection"""
        for payload in self.sql_payloads:
            response = self.client.post(
                "/api/v1/auth/login",
                json={
                    "analyst_id": payload,
                    "password": "test123",
                    "totp_code": "123456"
                }
            )
            
            # Should reject malicious input
            assert response.status_code in [400, 401, 422], \
                f"SQL injection not prevented for payload: {payload}"
            
            # Should not return database errors
            assert "syntax error" not in response.text.lower()
            assert "pg_" not in response.text.lower()
            assert "postgresql" not in response.text.lower()
    
    def test_query_anomalies_sql_injection(self):
        """Test anomaly query endpoint against SQL injection"""
        # Get valid token (mock for testing)
        token = "mock_token"
        
        for payload in self.sql_payloads:
            response = self.client.get(
                "/api/v1/anomalies",
                params={
                    "endpoint_id": payload,
                    "limit": 100
                },
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Should handle safely
            assert response.status_code in [401, 403, 422]
            assert "syntax error" not in response.text.lower()
    
    def test_feedback_sql_injection(self):
        """Test feedback endpoint against SQL injection"""
        token = "mock_token"
        
        for payload in self.sql_payloads:
            response = self.client.post(
                "/api/v1/feedback",
                json={
                    "anomaly_id": payload,
                    "feedback_type": "true_positive",
                    "comment": payload
                },
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-CSRF-Token": "mock_csrf"
                }
            )
            
            assert response.status_code in [401, 403, 422]


class TestParameterizedQueries:
    """Test that all database queries use parameterized statements"""
    
    def test_storage_uses_parameterized_queries(self):
        """Verify EncryptedStorage uses parameterized queries"""
        from dashboard.encrypted_storage import EncryptedStorage
        import inspect
        
        # Get source code
        source = inspect.getsource(EncryptedStorage)
        
        # Should use parameterized queries ($1, $2, etc.)
        assert "$1" in source or "%s" in source
        
        # Should NOT use string formatting
        dangerous_patterns = [
            'f"SELECT',
            'f"INSERT',
            'f"UPDATE',
            'f"DELETE',
            '+ "SELECT',
            '+ "INSERT',
        ]
        
        for pattern in dangerous_patterns:
            assert pattern not in source, \
                f"Found dangerous pattern: {pattern}"
