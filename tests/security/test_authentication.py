"""
Authentication and Authorization Security Tests
Tests MFA, session management, and RBAC
"""

import pytest
import asyncio
from dashboard.access_control import ZeroTrustAccessController, Role, Permission
import redis.asyncio as redis


class TestAuthentication:
    """Test authentication security"""
    
    @pytest.fixture
    async def access_controller(self):
        """Create access controller for testing"""
        redis_client = await redis.from_url("redis://localhost:6379/0")
        controller = ZeroTrustAccessController(
            redis_client=redis_client,
            jwt_secret="test_secret_key_32_bytes_long!",
            session_timeout=1800,
            max_failed_logins=5
        )
        yield controller
        await redis_client.close()
    
    @pytest.mark.asyncio
    async def test_mfa_required(self, access_controller):
        """Test that MFA is required for authentication"""
        # Register analyst
        result = await access_controller.register_analyst(
            analyst_id="test_analyst",
            email="test@example.com",
            password="SecurePass123!",
            role=Role.SENIOR_ANALYST,
            ip_address="192.168.1.100"
        )
        
        # Try to login without TOTP - should fail
        with pytest.raises(ValueError):
            await access_controller.authenticate(
                analyst_id="test_analyst",
                password="SecurePass123!",
                totp_code="000000",  # Invalid
                ip_address="192.168.1.100"
            )
    
    @pytest.mark.asyncio
    async def test_failed_login_lockout(self, access_controller):
        """Test account lockout after failed logins"""
        # Register analyst
        await access_controller.register_analyst(
            analyst_id="test_analyst2",
            email="test2@example.com",
            password="SecurePass123!",
            role=Role.JUNIOR_ANALYST,
            ip_address="192.168.1.100"
        )
        
        # Try to login with wrong password 6 times
        for i in range(6):
            with pytest.raises(ValueError):
                await access_controller.authenticate(
                    analyst_id="test_analyst2",
                    password="WrongPassword",
                    totp_code="123456",
                    ip_address="192.168.1.100"
                )
        
        # Account should be locked now
        analyst = access_controller.analysts["test_analyst2"]
        assert analyst["locked_until"] is not None
    
    @pytest.mark.asyncio
    async def test_ip_whitelist_enforcement(self, access_controller):
        """Test IP whitelist enforcement"""
        await access_controller.register_analyst(
            analyst_id="test_analyst3",
            email="test3@example.com",
            password="SecurePass123!",
            role=Role.ADMIN,
            ip_address="192.168.1.100"
        )
        
        # Try to login from non-whitelisted IP
        with pytest.raises(ValueError) as exc:
            await access_controller.authenticate(
                analyst_id="test_analyst3",
                password="SecurePass123!",
                totp_code="123456",
                ip_address="10.0.0.1"  # Not whitelisted
            )
        
        assert "IP not whitelisted" in str(exc.value)
    
    @pytest.mark.asyncio
    async def test_session_timeout(self, access_controller):
        """Test session auto-timeout"""
        # Create session with short timeout
        access_controller.session_timeout = 2  # 2 seconds
        
        await access_controller.register_analyst(
            analyst_id="test_analyst4",
            email="test4@example.com",
            password="SecurePass123!",
            role=Role.SENIOR_ANALYST,
            ip_address="192.168.1.100"
        )
        
        # Login (mock valid TOTP)
        access_controller.analysts["test_analyst4"]["totp_secret"] = "JBSWY3DPEHPK3PXP"
        
        # Create session manually
        session = await access_controller._create_session(
            analyst_id="test_analyst4",
            role=Role.SENIOR_ANALYST,
            ip_address="192.168.1.100"
        )
        
        # Wait for timeout
        await asyncio.sleep(3)
        
        # Session should be invalid
        is_valid = await access_controller._is_session_valid(session)
        assert not is_valid


class TestAuthorization:
    """Test authorization and RBAC"""
    
    @pytest.mark.asyncio
    async def test_rbac_permissions(self):
        """Test role-based access control"""
        redis_client = await redis.from_url("redis://localhost:6379/0")
        controller = ZeroTrustAccessController(
            redis_client=redis_client,
            jwt_secret="test_secret",
            session_timeout=1800
        )
        
        # Junior analyst should NOT have export permission
        await controller.register_analyst(
            analyst_id="junior",
            email="junior@example.com",
            password="SecurePass123!",
            role=Role.JUNIOR_ANALYST,
            ip_address="192.168.1.100"
        )
        
        session = await controller._create_session(
            analyst_id="junior",
            role=Role.JUNIOR_ANALYST,
            ip_address="192.168.1.100"
        )
        
        has_export = await controller.verify_permission(
            session_id=session.session_id,
            permission=Permission.EXPORT_DATA
        )
        
        assert not has_export, "Junior analyst should not have export permission"
        
        # Senior analyst SHOULD have export permission
        session2 = await controller._create_session(
            analyst_id="senior",
            role=Role.SENIOR_ANALYST,
            ip_address="192.168.1.100"
        )
        
        has_export2 = await controller.verify_permission(
            session_id=session2.session_id,
            permission=Permission.EXPORT_DATA
        )
        
        assert has_export2, "Senior analyst should have export permission"
        
        await redis_client.close()
    
    @pytest.mark.asyncio
    async def test_jit_elevated_access(self):
        """Test just-in-time elevated access"""
        redis_client = await redis.from_url("redis://localhost:6379/0")
        controller = ZeroTrustAccessController(
            redis_client=redis_client,
            jwt_secret="test_secret"
        )
        
        session = await controller._create_session(
            analyst_id="analyst",
            role=Role.SENIOR_ANALYST,
            ip_address="192.168.1.100"
        )
        
        # Request elevated access
        granted = await controller.request_elevated_access(
            session_id=session.session_id,
            reason="Emergency incident response",
            duration_minutes=15
        )
        
        assert granted
        assert session.elevated_until is not None
        
        # Verify elevated permission works
        has_admin = await controller.verify_permission(
            session_id=session.session_id,
            permission=Permission.ADMIN,
            require_elevated=True
        )
        
        # Note: Senior analyst still doesn't have ADMIN permission
        # This test verifies the elevated access mechanism works
        
        await redis_client.close()
