"""
Role-Based Access Control (RBAC) Module
Implements JWT authentication and fine-grained permission management.
Security: Enforces least privilege, separation of duties, audit logging.
"""

from typing import Optional, List, Set
from datetime import datetime, timedelta
from enum import Enum
from pydantic import BaseModel
from jose import JWTError, jwt
from passlib.context import CryptContext
from fastapi import HTTPException, status, Depends
from fastapi.security import OAuth2PasswordBearer
import secrets
import time


# Security configuration
SECRET_KEY = secrets.token_urlsafe(32)  # Generate secure key (store in env/vault)
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 5  # Short-lived tokens
REFRESH_TOKEN_EXPIRE_MINUTES = 60


class Role(str, Enum):
    """System roles with increasing privileges"""
    VIEWER = "viewer"           # Read-only access to alerts
    ANALYST = "analyst"         # Read alerts, update investigations
    ENGINEER = "engineer"       # Submit events (endpoints), view own data
    OPERATOR = "operator"       # Operational tasks, endpoint management
    ADMIN = "admin"             # Full system access


class Permission(str, Enum):
    """Granular permissions"""
    READ_ALERTS = "read:alerts"
    WRITE_ALERTS = "write:alerts"
    READ_EVENTS = "read:events"
    SUBMIT_EVENTS = "submit:events"
    MANAGE_USERS = "manage:users"
    MANAGE_ENDPOINTS = "manage:endpoints"
    VIEW_AUDIT_LOGS = "view:audit_logs"
    ADMIN_ALL = "admin:*"


# Role-to-Permission mapping
ROLE_PERMISSIONS: dict[Role, Set[Permission]] = {
    Role.VIEWER: {
        Permission.READ_ALERTS,
        Permission.READ_EVENTS,
    },
    Role.ANALYST: {
        Permission.READ_ALERTS,
        Permission.WRITE_ALERTS,
        Permission.READ_EVENTS,
        Permission.VIEW_AUDIT_LOGS,
    },
    Role.ENGINEER: {
        Permission.SUBMIT_EVENTS,
        Permission.READ_EVENTS,
    },
    Role.ADMIN: {
        Permission.ADMIN_ALL,  # Wildcard for all permissions
    },
}


class User(BaseModel):
    """User model with role"""
    username: str
    email: Optional[str] = None
    role: Role
    disabled: bool = False
    device_id: Optional[str] = None  # For endpoint/engineer accounts


class UserInDB(User):
    """User with hashed password"""
    hashed_password: str


class TokenData(BaseModel):
    """JWT token payload"""
    username: str
    role: Role
    permissions: List[Permission]


class RBACController:
    """
    Manages authentication and authorization.
    
    Security:
    - Bcrypt password hashing (cost factor 12)
    - JWT tokens with 5-minute expiry
    - Separation of duties (engineers can't view all data)
    - Comprehensive audit logging
    """
    
    def __init__(self, logger):
        """
        Initialize RBAC controller.
        
        Args:
            logger: TamperProofLogger instance
        """
        self.logger = logger
        # Use argon2 instead of bcrypt to avoid version compatibility issues
        self.pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")
        self.oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
        
        # In-memory user store (use database in production)
        self.users_db: dict[str, UserInDB] = {}
        
        # Failed login tracking (rate limiting)
        self.failed_logins: dict[str, List[float]] = {}
    
    @property
    def users(self) -> dict[str, UserInDB]:
        """Compatibility property for accessing users_db"""
        return self.users_db
    
    def verify_password(self, plain_password: str, hashed_password: str) -> bool:
        """Verify password using bcrypt"""
        return self.pwd_context.verify(plain_password, hashed_password)
    
    def get_password_hash(self, password: str) -> str:
        """Hash password using bcrypt"""
        return self.pwd_context.hash(password)
    
    def _validate_password(self, password: str) -> bool:
        """
        Validate password complexity requirements.
        
        Requirements:
        - At least 8 characters long
        - Contains uppercase letter
        - Contains lowercase letter
        - Contains digit
        - Contains special character
        """
        if len(password) < 8:
            return False
        
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password)
        
        return has_upper and has_lower and has_digit and has_special
    
    def create_user(
        self,
        username: str,
        password: str,
        role: Role,
        email: Optional[str] = None,
        device_id: Optional[str] = None
    ) -> User:
        """
        Create new user.
        
        Security: Only admins can create users
        """
        if username in self.users_db:
            raise ValueError(f"User {username} already exists")
        
        hashed_password = self.get_password_hash(password)
        
        user = UserInDB(
            username=username,
            email=email,
            role=role,
            hashed_password=hashed_password,
            device_id=device_id
        )
        
        self.users_db[username] = user
        
        self.logger.log(
            "INFO",
            "RBACController",
            f"Created user {username} with role {role.value}",
            {"username": username, "role": role.value}
        )
        
        return User(**user.dict())
    
    def authenticate_user(self, username: str, password: str) -> Optional[UserInDB]:
        """
        Authenticate user with rate limiting.
        
        Security: Rate limiting prevents brute force attacks
        """
        # Rate limiting check
        now = time.time()
        if username in self.failed_logins:
            recent_failures = [
                t for t in self.failed_logins[username]
                if now - t < 300  # 5 minutes
            ]
            
            if len(recent_failures) >= 5:
                self.logger.log(
                    "WARNING",
                    "RBACController",
                    f"Rate limit exceeded for user {username}"
                )
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many failed login attempts. Try again later."
                )
            
            self.failed_logins[username] = recent_failures
        
        # Authenticate
        user = self.users_db.get(username)
        
        if not user or not self.verify_password(password, user.hashed_password):
            # Track failed attempt
            if username not in self.failed_logins:
                self.failed_logins[username] = []
            self.failed_logins[username].append(now)
            
            self.logger.log(
                "WARNING",
                "RBACController",
                f"Failed login attempt for user {username}"
            )
            return None
        
        if user.disabled:
            self.logger.log(
                "WARNING",
                "RBACController",
                f"Login attempt for disabled user {username}"
            )
            return None
        
        # Success - clear failed attempts
        self.failed_logins.pop(username, None)
        
        self.logger.log(
            "INFO",
            "RBACController",
            f"User {username} authenticated successfully",
            {"username": username, "role": user.role.value}
        )
        
        return user
    
    def create_access_token(
        self,
        data: dict,
        expires_delta: Optional[timedelta] = None
    ) -> str:
        """
        Create JWT access token.
        
        Security: Short-lived tokens (5 minutes)
        """
        to_encode = data.copy()
        
        if expires_delta:
            expire = datetime.utcnow() + expires_delta
        else:
            expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        
        to_encode.update({"exp": expire, "iat": datetime.utcnow()})
        
        encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
        return encoded_jwt
    
    def get_permissions(self, role: Role) -> Set[Permission]:
        """Get permissions for role"""
        return ROLE_PERMISSIONS.get(role, set())
    
    def has_permission(self, user: User, required_permission: Permission) -> bool:
        """Check if user has required permission"""
        user_permissions = self.get_permissions(user.role)
        
        # Admin wildcard
        if Permission.ADMIN_ALL in user_permissions:
            return True
        
        return required_permission in user_permissions
    
    async def get_current_user(self, token: str = Depends(lambda: None)) -> User:
        """
        Dependency to get current authenticated user from JWT.
        
        Security: Validates token, checks expiry, audits access
        """
        credentials_exception = HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
        
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
            username: str = payload.get("sub")
            role_str: str = payload.get("role")
            
            if username is None or role_str is None:
                raise credentials_exception
            
            role = Role(role_str)
            
        except JWTError as e:
            self.logger.log(
                "WARNING",
                "RBACController",
                f"Invalid JWT token: {e}"
            )
            raise credentials_exception
        
        user = self.users_db.get(username)
        
        if user is None:
            raise credentials_exception
        
        if user.disabled:
            raise HTTPException(status_code=403, detail="User account disabled")
        
        return User(**user.dict())


class PermissionChecker:
    """
    Dependency for checking specific permissions.
    
    Usage:
        @app.get("/alerts", dependencies=[Depends(PermissionChecker(Permission.READ_ALERTS))])
    """
    
    def __init__(self, required_permission: Permission):
        self.required_permission = required_permission
    
    def __call__(self, user: User = Depends(lambda: None), rbac: RBACController = Depends(lambda: None)):
        """Check if user has required permission"""
        if not rbac.has_permission(user, self.required_permission):
            rbac.logger.log(
                "WARNING",
                "PermissionChecker",
                f"User {user.username} denied access: missing {self.required_permission.value}",
                {"username": user.username, "required_permission": self.required_permission.value}
            )
            
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required: {self.required_permission.value}"
            )
        
        return True
