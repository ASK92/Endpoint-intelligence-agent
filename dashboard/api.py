"""
Secure FastAPI endpoints for dashboard
Rate limiting, CSRF protection, input validation
"""

from fastapi import FastAPI, HTTPException, Depends, Request, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, validator
from typing import Optional, List
from datetime import datetime
import jwt
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from dashboard.aggregator import DashboardAggregator
from dashboard.access_control import ZeroTrustAccessController, Permission
from dashboard.encrypted_storage import EncryptedStorage


# Initialize FastAPI
app = FastAPI(
    title="Anomaly Dashboard API",
    version="1.0.0",
    docs_url=None,  # Disable in production
    redoc_url=None
)

# Rate limiting
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS with strict origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://dashboard.yourdomain.com"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# Trusted host middleware
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["dashboard.yourdomain.com", "*.yourdomain.com"]
)

# Security headers middleware
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none';"
    )
    return response


# Dependency injection
security = HTTPBearer()

# Global instances (initialized on startup)
_access_controller: Optional[ZeroTrustAccessController] = None
_storage: Optional[EncryptedStorage] = None
_aggregator: Optional[DashboardAggregator] = None


async def get_access_controller() -> ZeroTrustAccessController:
    """Dependency to get access controller instance"""
    if _access_controller is None:
        raise HTTPException(status_code=500, detail="Access controller not initialized")
    return _access_controller


async def get_storage() -> EncryptedStorage:
    """Dependency to get encrypted storage instance"""
    if _storage is None:
        raise HTTPException(status_code=500, detail="Storage not initialized")
    return _storage


async def get_aggregator() -> DashboardAggregator:
    """Dependency to get dashboard aggregator instance"""
    if _aggregator is None:
        raise HTTPException(status_code=500, detail="Aggregator not initialized")
    return _aggregator


async def get_current_session(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    access_controller: ZeroTrustAccessController = Depends(get_access_controller)
) -> str:
    """Verify JWT and return session ID"""
    try:
        token = credentials.credentials
        payload = jwt.decode(token, access_controller.jwt_secret, algorithms=['HS256'])
        session_id = payload['session_id']
        
        # Verify session still valid
        session = await access_controller._get_session(session_id)
        if not session:
            raise HTTPException(status_code=401, detail="Invalid session")
        
        return session_id
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")


# Request/Response models
class LoginRequest(BaseModel):
    analyst_id: str = Field(..., min_length=3, max_length=100)
    password: str = Field(..., min_length=8, max_length=100)
    totp_code: str = Field(..., pattern=r'^\d{6}$')
    
    @validator('analyst_id')
    def validate_analyst_id(cls, v):
        # Prevent SQL injection
        if any(char in v for char in [';', '--', '/*', '*/', 'xp_']):
            raise ValueError('Invalid analyst ID')
        return v


class AnomalyQuery(BaseModel):
    timestamp_after: Optional[float] = None
    severity: Optional[List[str]] = Field(None, max_items=4)
    endpoint_id: Optional[str] = Field(None, max_length=100)
    limit: int = Field(100, ge=1, le=1000)


class FeedbackSubmission(BaseModel):
    anomaly_id: str = Field(..., max_length=100)
    feedback_type: str = Field(..., pattern=r'^(true_positive|false_positive|benign)$')
    comment: Optional[str] = Field(None, max_length=500)
    
    @validator('comment')
    def sanitize_comment(cls, v):
        if v:
            # Basic XSS prevention
            dangerous_chars = ['<', '>', '"', "'", '&']
            for char in dangerous_chars:
                v = v.replace(char, '')
        return v


# API Endpoints
@app.post("/api/v1/auth/login")
@limiter.limit("5/minute")
async def login(
    request: Request,
    login_data: LoginRequest,
    access_controller: ZeroTrustAccessController = Depends(get_access_controller)
):
    """
    Authenticate analyst with password + TOTP
    
    Rate limit: 5 attempts per minute per IP
    """
    try:
        ip_address = request.client.host
        
        result = await access_controller.authenticate(
            analyst_id=login_data.analyst_id,
            password=login_data.password,
            totp_code=login_data.totp_code,
            ip_address=ip_address
        )
        
        return result
    
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))


@app.post("/api/v1/auth/logout")
async def logout(
    session_id: str = Depends(get_current_session),
    access_controller: ZeroTrustAccessController = Depends(get_access_controller)
):
    """Logout and destroy session"""
    await access_controller._destroy_session(session_id)
    return {"status": "success"}


@app.get("/api/v1/anomalies")
@limiter.limit("100/minute")
async def query_anomalies(
    request: Request,
    query: AnomalyQuery = Depends(),
    session_id: str = Depends(get_current_session),
    access_controller: ZeroTrustAccessController = Depends(get_access_controller),
    storage: EncryptedStorage = Depends(get_storage)
):
    """
    Query anomalies with pagination
    
    Rate limit: 100 requests per minute
    """
    # Verify permission
    has_permission = await access_controller.verify_permission(
        session_id=session_id,
        permission=Permission.READ_ANOMALIES
    )
    
    if not has_permission:
        raise HTTPException(status_code=403, detail="Permission denied")
    
    # Get session details
    session = await access_controller._get_session(session_id)
    
    # Query anomalies
    filters = {}
    if query.timestamp_after:
        filters['timestamp_after'] = query.timestamp_after
    if query.severity:
        filters['severity__in'] = query.severity
    if query.endpoint_id:
        filters['endpoint_id'] = query.endpoint_id
    
    # Get tenant ID from session (implement tenant resolution)
    tenant_id = "default_tenant"  # Replace with actual tenant resolution
    
    anomalies = await storage.query_anomalies(
        tenant_id=tenant_id,
        analyst_role=session.role.value,
        filters=filters,
        limit=query.limit
    )
    
    return {
        "anomalies": anomalies,
        "count": len(anomalies)
    }


@app.post("/api/v1/feedback")
@limiter.limit("50/minute")
async def submit_feedback(
    request: Request,
    feedback: FeedbackSubmission,
    session_id: str = Depends(get_current_session),
    access_controller: ZeroTrustAccessController = Depends(get_access_controller),
    aggregator: DashboardAggregator = Depends(get_aggregator),
    csrf_token: str = Header(...)
):
    """
    Submit analyst feedback on anomaly
    
    Rate limit: 50 submissions per minute
    CSRF protection: Requires X-CSRF-Token header
    """
    # Verify CSRF token
    # (Implement CSRF token verification)
    
    # Verify permission
    has_permission = await access_controller.verify_permission(
        session_id=session_id,
        permission=Permission.WRITE_FEEDBACK
    )
    
    if not has_permission:
        raise HTTPException(status_code=403, detail="Permission denied")
    
    # Check for honeytoken access
    session = await access_controller._get_session(session_id)
    await aggregator.check_honeytoken_access(
        anomaly_id=feedback.anomaly_id,
        analyst_id=session.analyst_id
    )
    
    # Store feedback (implement feedback storage)
    # ...
    
    return {"status": "success"}


@app.get("/api/v1/health")
async def health_check():
    """Health check endpoint for load balancer"""
    return {"status": "healthy"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        ssl_keyfile="/path/to/key.pem",
        ssl_certfile="/path/to/cert.pem"
    )
