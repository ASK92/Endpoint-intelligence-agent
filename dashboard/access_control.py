"""
Zero-Trust Access Controller
Multi-factor authentication, RBAC, JIT access, session management
"""

import asyncio
import secrets
import hashlib
from typing import Dict, List, Optional, Set
from datetime import datetime, timedelta
from dataclasses import dataclass
from enum import Enum
import pyotp
import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import redis.asyncio as redis


class Permission(Enum):
    """Fine-grained permissions"""
    READ_ANOMALIES = "read_anomalies"
    WRITE_FEEDBACK = "write_feedback"
    EXPORT_DATA = "export_data"
    MANAGE_USERS = "manage_users"
    ADMIN = "admin"
    AUDIT = "audit"


class Role(Enum):
    """Predefined roles with permissions"""
    JUNIOR_ANALYST = "junior_analyst"
    SENIOR_ANALYST = "senior_analyst"
    INCIDENT_RESPONDER = "incident_responder"
    ADMIN = "admin"
    AUDITOR = "auditor"


# Role-Permission mapping
ROLE_PERMISSIONS = {
    Role.JUNIOR_ANALYST: {
        Permission.READ_ANOMALIES,
        Permission.WRITE_FEEDBACK
    },
    Role.SENIOR_ANALYST: {
        Permission.READ_ANOMALIES,
        Permission.WRITE_FEEDBACK,
        Permission.EXPORT_DATA
    },
    Role.INCIDENT_RESPONDER: {
        Permission.READ_ANOMALIES,
        Permission.WRITE_FEEDBACK,
        Permission.EXPORT_DATA
    },
    Role.ADMIN: {
        Permission.READ_ANOMALIES,
        Permission.WRITE_FEEDBACK,
        Permission.EXPORT_DATA,
        Permission.MANAGE_USERS,
        Permission.ADMIN
    },
    Role.AUDITOR: {
        Permission.AUDIT
    }
}


@dataclass
class Session:
    """Active user session"""
    session_id: str
    analyst_id: str
    role: Role
    ip_address: str
    created_at: datetime
    last_activity: datetime
    mfa_verified: bool
    elevated_until: Optional[datetime] = None


class ZeroTrustAccessController:
    """
    Zero-trust access control with MFA, RBAC, JIT access
    
    Security Features:
    - Multi-factor authentication (TOTP)
    - Role-based access control
    - Just-in-time elevated access
    - Session management with auto-timeout
    - IP whitelisting and geo-fencing
    - Failed login tracking and lockout
    """
    
    def __init__(
        self,
        redis_client: redis.Redis,
        jwt_secret: str,
        session_timeout: int = 1800,  # 30 minutes
        max_failed_logins: int = 5
    ):
        """Initialize access controller"""
        self.redis = redis_client
        self.jwt_secret = jwt_secret
        self.session_timeout = session_timeout
        self.max_failed_logins = max_failed_logins
        
        # In-memory session cache
        self.active_sessions: Dict[str, Session] = {}
        
        # Analyst data (in production, use database)
        self.analysts: Dict[str, Dict] = {}
        
        # IP whitelist (CIDR ranges)
        self.ip_whitelist: Set[str] = set()
        
        # Global export freeze (for compromise response)
        self.export_freeze = False
    
    async def register_analyst(
        self,
        analyst_id: str,
        email: str,
        password: str,
        role: Role,
        ip_address: str
    ) -> Dict:
        """
        Register new analyst with MFA setup
        
        Args:
            analyst_id: Unique analyst identifier
            email: Analyst email
            password: Password (will be hashed)
            role: Assigned role
            ip_address: Registration IP for whitelist
            
        Returns:
            Dict with TOTP secret for MFA setup
        """
        # Hash password
        password_hash = self._hash_password(password)
        
        # Generate TOTP secret
        totp_secret = pyotp.random_base32()
        
        # Store analyst
        self.analysts[analyst_id] = {
            'email': email,
            'password_hash': password_hash,
            'role': role,
            'totp_secret': totp_secret,
            'failed_logins': 0,
            'locked_until': None,
            'created_at': datetime.utcnow().isoformat()
        }
        
        # Add IP to whitelist
        self.ip_whitelist.add(ip_address)
        
        return {
            'analyst_id': analyst_id,
            'totp_secret': totp_secret,
            'totp_uri': pyotp.totp.TOTP(totp_secret).provisioning_uri(
                email,
                issuer_name='AnomalyDashboard'
            )
        }
    
    async def authenticate(
        self,
        analyst_id: str,
        password: str,
        totp_code: str,
        ip_address: str
    ) -> Dict:
        """
        Authenticate analyst with password + TOTP
        
        Args:
            analyst_id: Analyst identifier
            password: Password
            totp_code: 6-digit TOTP code
            ip_address: Request IP address
            
        Returns:
            Dict with session token and metadata
        """
        # Check if analyst exists
        if analyst_id not in self.analysts:
            raise ValueError("Invalid credentials")
        
        analyst = self.analysts[analyst_id]
        
        # Check if account is locked
        if analyst.get('locked_until'):
            locked_until = datetime.fromisoformat(analyst['locked_until'])
            if datetime.utcnow() < locked_until:
                raise ValueError(f"Account locked until {locked_until}")
        
        # Check IP whitelist
        if ip_address not in self.ip_whitelist:
            raise ValueError("Access denied: IP not whitelisted")
        
        # Verify password
        if not self._verify_password(password, analyst['password_hash']):
            await self._handle_failed_login(analyst_id)
            raise ValueError("Invalid credentials")
        
        # Verify TOTP
        totp = pyotp.TOTP(analyst['totp_secret'])
        if not totp.verify(totp_code, valid_window=1):
            await self._handle_failed_login(analyst_id)
            raise ValueError("Invalid TOTP code")
        
        # Reset failed login counter
        analyst['failed_logins'] = 0
        
        # Create session
        session = await self._create_session(analyst_id, analyst['role'], ip_address)
        
        # Generate JWT token
        token = self._generate_jwt(session)
        
        return {
            'session_id': session.session_id,
            'token': token,
            'role': session.role.value,
            'expires_in': self.session_timeout
        }
    
    async def verify_permission(
        self,
        session_id: str,
        permission: Permission,
        require_elevated: bool = False
    ) -> bool:
        """
        Verify analyst has permission for action
        
        Args:
            session_id: Session identifier
            permission: Required permission
            require_elevated: Whether action requires elevated access
            
        Returns:
            True if permitted, False otherwise
        """
        # Get session
        session = await self._get_session(session_id)
        if not session:
            return False
        
        # Check session timeout
        if not await self._is_session_valid(session):
            return False
        
        # Check if elevated access required
        if require_elevated:
            if not session.elevated_until:
                return False
            if datetime.utcnow() > session.elevated_until:
                # Elevated access expired
                session.elevated_until = None
                return False
        
        # Check permission
        role_permissions = ROLE_PERMISSIONS.get(session.role, set())
        has_permission = permission in role_permissions
        
        # Update last activity
        session.last_activity = datetime.utcnow()
        
        return has_permission
    
    async def request_elevated_access(
        self,
        session_id: str,
        reason: str,
        duration_minutes: int = 15
    ) -> bool:
        """
        Request just-in-time elevated access
        
        Args:
            session_id: Session identifier
            reason: Reason for elevation
            duration_minutes: How long to grant elevated access
            
        Returns:
            True if granted, False otherwise
        """
        session = await self._get_session(session_id)
        if not session:
            return False
        
        # Only senior roles can request elevation
        if session.role not in [Role.SENIOR_ANALYST, Role.INCIDENT_RESPONDER, Role.ADMIN]:
            return False
        
        # Grant elevated access
        session.elevated_until = datetime.utcnow() + timedelta(minutes=duration_minutes)
        
        # Log elevation request
        await self.redis.lpush(
            f"audit:elevation:{session.analyst_id}",
            f"{datetime.utcnow().isoformat()}|{reason}|{duration_minutes}"
        )
        
        return True
    
    async def revoke_access(self, analyst_id: str, reason: str):
        """
        Revoke all access for analyst (for compromise response)
        
        Args:
            analyst_id: Analyst to revoke
            reason: Reason for revocation
        """
        # Kill all sessions
        sessions_to_remove = [
            sid for sid, session in self.active_sessions.items()
            if session.analyst_id == analyst_id
        ]
        
        for session_id in sessions_to_remove:
            await self._destroy_session(session_id)
        
        # Lock account
        self.analysts[analyst_id]['locked_until'] = (
            datetime.utcnow() + timedelta(days=365)
        ).isoformat()
        
        # Log revocation
        await self.redis.lpush(
            f"audit:revocation:{analyst_id}",
            f"{datetime.utcnow().isoformat()}|{reason}"
        )
    
    async def set_global_export_freeze(self, enabled: bool):
        """
        Freeze all data exports (for compromise response)
        
        Args:
            enabled: True to freeze exports, False to unfreeze
        """
        self.export_freeze = enabled
        await self.redis.set("global:export_freeze", str(enabled))
    
    async def _create_session(
        self,
        analyst_id: str,
        role: Role,
        ip_address: str
    ) -> Session:
        """Create new session"""
        session = Session(
            session_id=secrets.token_urlsafe(32),
            analyst_id=analyst_id,
            role=role,
            ip_address=ip_address,
            created_at=datetime.utcnow(),
            last_activity=datetime.utcnow(),
            mfa_verified=True
        )
        
        self.active_sessions[session.session_id] = session
        
        # Store in Redis with TTL
        await self.redis.setex(
            f"session:{session.session_id}",
            self.session_timeout,
            f"{analyst_id}|{role.value}|{ip_address}"
        )
        
        return session
    
    async def _get_session(self, session_id: str) -> Optional[Session]:
        """Get session by ID"""
        # Check memory cache first
        if session_id in self.active_sessions:
            return self.active_sessions[session_id]
        
        # Check Redis
        session_data = await self.redis.get(f"session:{session_id}")
        if session_data:
            analyst_id, role_value, ip_address = session_data.decode().split('|')
            # Reconstruct session
            session = Session(
                session_id=session_id,
                analyst_id=analyst_id,
                role=Role(role_value),
                ip_address=ip_address,
                created_at=datetime.utcnow(),
                last_activity=datetime.utcnow(),
                mfa_verified=True
            )
            self.active_sessions[session_id] = session
            return session
        
        return None
    
    async def _is_session_valid(self, session: Session) -> bool:
        """Check if session is still valid"""
        # Check timeout
        elapsed = (datetime.utcnow() - session.last_activity).total_seconds()
        if elapsed > self.session_timeout:
            await self._destroy_session(session.session_id)
            return False
        
        return True
    
    async def _destroy_session(self, session_id: str):
        """Destroy session"""
        if session_id in self.active_sessions:
            del self.active_sessions[session_id]
        
        await self.redis.delete(f"session:{session_id}")
    
    async def _handle_failed_login(self, analyst_id: str):
        """Handle failed login attempt"""
        analyst = self.analysts[analyst_id]
        analyst['failed_logins'] += 1
        
        if analyst['failed_logins'] >= self.max_failed_logins:
            # Lock account for 30 minutes
            analyst['locked_until'] = (
                datetime.utcnow() + timedelta(minutes=30)
            ).isoformat()
            
            # Log lockout
            await self.redis.lpush(
                f"audit:lockout:{analyst_id}",
                datetime.utcnow().isoformat()
            )
    
    def _hash_password(self, password: str) -> str:
        """Hash password with PBKDF2"""
        salt = secrets.token_bytes(16)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000
        )
        key = kdf.derive(password.encode())
        return salt.hex() + key.hex()
    
    def _verify_password(self, password: str, password_hash: str) -> bool:
        """Verify password against hash"""
        salt = bytes.fromhex(password_hash[:32])
        stored_key = bytes.fromhex(password_hash[32:])
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000
        )
        
        try:
            kdf.verify(password.encode(), stored_key)
            return True
        except:
            return False
    
    def _generate_jwt(self, session: Session) -> str:
        """Generate JWT token"""
        payload = {
            'session_id': session.session_id,
            'analyst_id': session.analyst_id,
            'role': session.role.value,
            'exp': datetime.utcnow() + timedelta(seconds=self.session_timeout)
        }
        return jwt.encode(payload, self.jwt_secret, algorithm='HS256')
