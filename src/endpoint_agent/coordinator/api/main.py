"""
FastAPI Application - Multi-Domain Correlation Engine API
Implements JWT authentication, rate limiting, and secure endpoints.
"""

import time
from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from contextlib import asynccontextmanager
from pathlib import Path
import sys

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from endpoint_agent.coordinator.event_validator import EventValidator, SignedEvent
from endpoint_agent.coordinator.rbac_controller import (
    RBACController, Role, Permission, PermissionChecker, User
)
from endpoint_agent.coordinator.correlation_engine import CorrelationEngine, CorrelationRule
from endpoint_agent.coordinator.deception_handler import DeceptionSignalHandler, DeceptionAsset
from endpoint_agent.coordinator.secure_graph_storage import SecureGraphStorage
from crypto.attestor import CryptographicEventAttestor
from audit.tamper_proof_logger import TamperProofLogger


# Rate limiter
limiter = Limiter(key_func=get_remote_address)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan manager.
    
    Initializes all components on startup, cleans up on shutdown.
    """
    # Initialize logger
    log_path = Path("./data/coordinator/audit.db")
    attestor = CryptographicEventAttestor()
    logger = TamperProofLogger(log_path, attestor)
    
    # Initialize components
    validator = EventValidator(logger)
    rbac = RBACController(logger)
    correlation_engine = CorrelationEngine(logger, validator)
    deception_handler = DeceptionSignalHandler(logger, attestor.private_key)
    
    # Initialize storage
    import os
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    
    storage_key = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"coordinator-storage-salt",  # Use secure salt in production
        iterations=480_000,
    ).derive(b"coordinator-master-key")  # Use vault/env in production
    
    storage = SecureGraphStorage(
        Path("./data/coordinator/graph.db"),
        storage_key,
        logger
    )
    
    # Create default admin user
    try:
        rbac.create_user(
            username="admin",
            password="ChangeMe123!",  # Change in production!
            role=Role.ADMIN,
            email="admin@example.com"
        )
    except ValueError:
        pass  # User already exists
    
    # Store in app state
    app.state.logger = logger
    app.state.validator = validator
    app.state.rbac = rbac
    app.state.correlation_engine = correlation_engine
    app.state.deception_handler = deception_handler
    app.state.storage = storage
    
    logger.log("INFO", "API", "Coordinator API started")
    
    yield
    
    # Cleanup
    logger.log("INFO", "API", "Coordinator API shutting down")


# Create FastAPI app
app = FastAPI(
    title="Endpoint Intelligence Coordinator API",
    description="Multi-domain correlation engine with zero-trust security",
    version="1.0.0",
    lifespan=lifespan
)

# Add rate limiter
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Security middleware
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["localhost", "127.0.0.1", "coordinator.example.com"]
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://dashboard.example.com"],  # Whitelist only
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)


# Dependency to get current user
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="api/v1/token")


async def get_current_user(
    token: str = Depends(oauth2_scheme),
    request: Request = None
) -> User:
    """Dependency to get authenticated user from JWT token"""
    rbac: RBACController = request.app.state.rbac
    return await rbac.get_current_user(token)


@app.get("/")
async def root():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "service": "Endpoint Intelligence Coordinator",
        "version": "1.0.0"
    }


@app.post("/api/v1/token")
@limiter.limit("5/minute")
async def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends()
):
    """
    Authenticate and get JWT access token.
    
    Security: Rate limited to 5 attempts per minute
    """
    rbac: RBACController = request.app.state.rbac
    logger: TamperProofLogger = request.app.state.logger
    
    user = rbac.authenticate_user(form_data.username, form_data.password)
    
    if not user:
        logger.log(
            "WARNING",
            "API",
            f"Failed login attempt for {form_data.username}",
            {"username": form_data.username, "ip": request.client.host}
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # Create access token
    from datetime import timedelta
    access_token = rbac.create_access_token(
        data={
            "sub": user.username,
            "role": user.role.value
        },
        expires_delta=timedelta(minutes=5)
    )
    
    logger.log(
        "INFO",
        "API",
        f"User {user.username} authenticated successfully",
        {"username": user.username, "role": user.role.value}
    )
    
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": 300
    }


@app.post("/api/v1/events")
@limiter.limit("100/minute")
async def submit_event(
    request: Request,
    signed_event: SignedEvent,
    current_user: User = Depends(get_current_user)
):
    """
    Submit security event for correlation.
    
    Security:
    - Requires SUBMIT_EVENTS permission
    - Rate limited to 100 events/minute per endpoint
    - Full cryptographic validation
    """
    # Check permission
    rbac: RBACController = request.app.state.rbac
    if not rbac.has_permission(current_user, Permission.SUBMIT_EVENTS):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions"
        )
    
    validator: EventValidator = request.app.state.validator
    correlation_engine: CorrelationEngine = request.app.state.correlation_engine
    deception_handler: DeceptionSignalHandler = request.app.state.deception_handler
    logger: TamperProofLogger = request.app.state.logger
    
    # Validate event (multi-layer security)
    is_valid, validated_event, error_msg = validator.validate_event(signed_event)
    
    if not is_valid:
        logger.log(
            "WARNING",
            "API",
            f"Invalid event rejected: {error_msg}",
            {"user": current_user.username, "error": error_msg}
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Event validation failed: {error_msg}"
        )
    
    # Add to correlation graph
    event_dict = validated_event.dict()
    success = correlation_engine.add_event_to_graph(event_dict)
    
    if not success:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to process event"
        )
    
    # Check for deception asset interaction
    deception_alert = deception_handler.process_deception_interaction(event_dict)
    
    response = {
        "status": "accepted",
        "event_id": validated_event.event_id,
        "device_id": validated_event.device_id
    }
    
    if deception_alert:
        response["deception_alert"] = deception_alert
        response["severity"] = "critical"
    
    return response


@app.get("/api/v1/correlations")
@limiter.limit("60/minute")
async def get_correlations(
    request: Request,
    time_window: int = 300,
    current_user: User = Depends(get_current_user)
):
    """
    Get compound anomalies from correlation engine.
    
    Security: Requires READ_ALERTS permission
    """
    rbac: RBACController = request.app.state.rbac
    if not rbac.has_permission(current_user, Permission.READ_ALERTS):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions"
        )
    
    correlation_engine: CorrelationEngine = request.app.state.correlation_engine
    
    # Run correlation
    anomalies = correlation_engine.correlate_events(time_window_seconds=time_window)
    
    return {
        "anomalies": anomalies,
        "count": len(anomalies),
        "time_window_seconds": time_window
    }


@app.get("/api/v1/graph/query")
@limiter.limit("30/minute")
async def query_graph(
    request: Request,
    query_type: str,
    limit: int = 100,
    current_user: User = Depends(get_current_user)
):
    """
    Query correlation graph.
    
    Security:
    - Requires READ_EVENTS permission
    - Rate limited
    - Query parameters sanitized
    """
    rbac: RBACController = request.app.state.rbac
    if not rbac.has_permission(current_user, Permission.READ_EVENTS):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions"
        )
    
    correlation_engine: CorrelationEngine = request.app.state.correlation_engine
    
    # Get query parameters from request
    params = dict(request.query_params)
    params.pop('query_type', None)
    params.pop('limit', None)
    
    results = correlation_engine.query_graph(
        query_type=query_type,
        params=params,
        limit=min(limit, 1000)  # Cap at 1000
    )
    
    return {
        "results": results,
        "count": len(results)
    }


@app.get("/api/v1/statistics")
@limiter.limit("60/minute")
async def get_statistics(
    request: Request,
    current_user: User = Depends(get_current_user)
):
    """
    Get correlation engine statistics.
    
    Security: Requires READ_EVENTS permission
    """
    rbac: RBACController = request.app.state.rbac
    if not rbac.has_permission(current_user, Permission.READ_EVENTS):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions"
        )
    
    correlation_engine: CorrelationEngine = request.app.state.correlation_engine
    
    stats = correlation_engine.get_statistics()
    
    return stats


@app.post("/api/v1/deception/register")
@limiter.limit("10/minute")
async def register_deception_asset(
    request: Request,
    asset: DeceptionAsset,
    current_user: User = Depends(get_current_user)
):
    """
    Register deception asset.
    
    Security: Requires ADMIN role
    """
    if current_user.role != Role.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required"
        )
    
    deception_handler: DeceptionSignalHandler = request.app.state.deception_handler
    deception_handler.register_asset(asset)
    
    return {
        "status": "registered",
        "asset_id": asset.asset_id
    }


@app.get("/api/v1/deception/interactions")
@limiter.limit("60/minute")
async def get_deception_interactions(
    request: Request,
    time_window: int = 3600,
    current_user: User = Depends(get_current_user)
):
    """
    Get recent deception asset interactions.
    
    Security: Requires READ_ALERTS permission
    """
    rbac: RBACController = request.app.state.rbac
    if not rbac.has_permission(current_user, Permission.READ_ALERTS):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions"
        )
    
    deception_handler: DeceptionSignalHandler = request.app.state.deception_handler
    
    interactions = deception_handler.get_recent_interactions(time_window)
    
    return {
        "interactions": interactions,
        "count": len(interactions)
    }


@app.post("/api/v1/endpoints/register")
@limiter.limit("10/minute")
async def register_endpoint(
    request: Request,
    device_id: str,
    public_key_pem: str,
    current_user: User = Depends(get_current_user)
):
    """
    Register endpoint's public key for event verification.
    
    Security: Requires MANAGE_ENDPOINTS permission
    """
    rbac: RBACController = request.app.state.rbac
    if not rbac.has_permission(current_user, Permission.MANAGE_ENDPOINTS):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions"
        )
    
    validator: EventValidator = request.app.state.validator
    
    try:
        validator.register_endpoint(device_id, public_key_pem.encode('utf-8'))
        
        return {
            "status": "registered",
            "device_id": device_id
        }
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Registration failed: {str(e)}"
        )


@app.post("/api/v1/rules/add")
@limiter.limit("10/minute")
async def add_correlation_rule(
    request: Request,
    rule: CorrelationRule,
    current_user: User = Depends(get_current_user)
):
    """
    Add correlation rule.
    
    Security: Requires ADMIN role
    """
    if current_user.role != Role.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required"
        )
    
    correlation_engine: CorrelationEngine = request.app.state.correlation_engine
    correlation_engine.add_correlation_rule(rule)
    
    return {
        "status": "added",
        "rule_id": rule.rule_id
    }


@app.get("/api/v1/audit/logs")
@limiter.limit("30/minute")
async def get_audit_logs(
    request: Request,
    limit: int = 100,
    current_user: User = Depends(get_current_user)
):
    """
    Get audit logs.
    
    Security: Requires VIEW_AUDIT_LOGS permission
    """
    rbac: RBACController = request.app.state.rbac
    if not rbac.has_permission(current_user, Permission.VIEW_AUDIT_LOGS):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions"
        )
    
    logger: TamperProofLogger = request.app.state.logger
    
    logs = logger.get_logs(limit=min(limit, 1000))
    
    return {
        "logs": logs,
        "count": len(logs)
    }


if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8443,
        ssl_keyfile="./certs/server-key.pem",
        ssl_certfile="./certs/server.pem",
        reload=False,
        log_level="info"
    )
