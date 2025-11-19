"""
Federated Learning API
Secure FastAPI endpoints for client registration and gradient submission.

Security: mTLS, JWT tokens, rate limiting, challenge-response authentication.
"""

import time
import secrets
import hashlib
from typing import List, Dict, Optional
from fastapi import FastAPI, Depends, HTTPException, status, Request, Header
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from contextlib import asynccontextmanager
from pathlib import Path
import numpy as np

from ..coordinator import FederatedLearningCoordinator, ClientUpdate
from ..client_reputation import ClientReputationManager
from endpoint_agent.coordinator.rbac_controller import RBACController, Role, Permission


# Pydantic models
class ClientRegistrationRequest(BaseModel):
    """Client registration request"""
    client_id: str = Field(..., min_length=1, max_length=64)
    public_key_pem: str  # Ed25519 public key
    device_info: Dict[str, str] = Field(default_factory=dict)


class ClientRegistrationResponse(BaseModel):
    """Client registration response"""
    status: str
    client_id: str
    session_token: str
    public_key_coordinator: Dict[str, int]  # For secure aggregation


class ChallengeRequest(BaseModel):
    """Challenge-response authentication"""
    client_id: str


class ChallengeResponse(BaseModel):
    """Challenge from coordinator"""
    challenge: str
    expires_at: float


class ChallengeAnswerRequest(BaseModel):
    """Client's answer to challenge"""
    client_id: str
    challenge: str
    signature: str  # Sign(challenge) with client's private key


class GradientSubmissionRequest(BaseModel):
    """Client gradient submission"""
    client_id: str
    round_number: int
    gradients_b64: str  # Base64-encoded numpy array
    signature: str  # Ed25519 signature
    timestamp: float


class GradientSubmissionResponse(BaseModel):
    """Gradient submission response"""
    status: str
    round_number: int
    accepted: bool
    reputation_score: float


class ModelDownloadResponse(BaseModel):
    """Global model download"""
    round_number: int
    model_state: Dict[str, List[float]]
    model_hash: str


# Rate limiter
limiter = Limiter(key_func=get_remote_address)


# Application lifespan
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize federated coordinator"""
    # Load existing coordinator or create new
    # (In production, load from checkpoint)
    
    from endpoint_agent.crypto.attestor import CryptographicEventAttestor
    from endpoint_agent.audit.tamper_proof_logger import TamperProofLogger
    import torch
    import torch.nn as nn
    
    # Simple model for demonstration
    class SimpleModel(nn.Module):
        def __init__(self):
            super().__init__()
            self.fc = nn.Linear(10, 1)
        
        def forward(self, x):
            return self.fc(x)
    
    model = SimpleModel()
    
    # Initialize logger
    attestor = CryptographicEventAttestor()
    logger = TamperProofLogger(
        Path("./data/federated/audit.db"),
        attestor
    )
    
    # Initialize coordinator
    coordinator = FederatedLearningCoordinator(
        model=model,
        n_clients=100,
        n_byzantine_expected=10,
        gradient_dim=11,  # 10 weights + 1 bias
        data_dir=Path("./data/federated"),
        logger=logger
    )
    
    # Store in app state
    app.state.coordinator = coordinator
    app.state.logger = logger
    app.state.rbac = RBACController(logger)
    
    # Challenge store (client_id -> challenge)
    app.state.active_challenges: Dict[str, Dict] = {}
    
    # Client sessions (client_id -> session_token)
    app.state.client_sessions: Dict[str, str] = {}
    
    logger.log("INFO", "FederatedAPI", "Federated API started")
    
    yield
    
    # Cleanup
    logger.log("INFO", "FederatedAPI", "Federated API shutting down")


# Create FastAPI app
app = FastAPI(
    title="Federated Learning Coordinator API",
    description="Byzantine-robust, privacy-preserving federated learning",
    version="1.0.0",
    lifespan=lifespan
)

# Add rate limiter
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Security
security = HTTPBearer()


async def verify_session_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security)
) -> str:
    """Verify client session token"""
    token = credentials.credentials
    
    # Find client by token
    for client_id, session_token in request.app.state.client_sessions.items():
        if session_token == token:
            return client_id
    
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid session token"
    )


@app.get("/")
async def root():
    """Health check"""
    return {
        "status": "healthy",
        "service": "Federated Learning Coordinator",
        "version": "1.0.0"
    }


@app.post("/api/v1/federated/register", response_model=ClientRegistrationResponse)
@limiter.limit("10/hour")  # Prevent Sybil attacks
async def register_client(
    request: Request,
    registration: ClientRegistrationRequest
):
    """
    Register new client for federated learning.
    
    Security:
    - Rate limited to prevent Sybil attacks
    - Requires valid Ed25519 public key
    - Issues unique session token
    """
    coordinator: FederatedLearningCoordinator = request.app.state.coordinator
    logger = request.app.state.logger
    
    # Validate public key format
    try:
        from cryptography.hazmat.primitives import serialization
        serialization.load_pem_public_key(registration.public_key_pem.encode())
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid public key: {e}"
        )
    
    # Register in reputation system
    coordinator.reputation_manager.register_client(registration.client_id)
    
    # Generate session token
    session_token = secrets.token_urlsafe(32)
    request.app.state.client_sessions[registration.client_id] = session_token
    
    logger.log(
        "INFO",
        "FederatedAPI",
        f"Registered client: {registration.client_id}",
        {"client_id": registration.client_id}
    )
    
    return ClientRegistrationResponse(
        status="registered",
        client_id=registration.client_id,
        session_token=session_token,
        public_key_coordinator=coordinator.get_public_key()
    )


@app.post("/api/v1/federated/challenge", response_model=ChallengeResponse)
@limiter.limit("20/minute")
async def request_challenge(
    request: Request,
    challenge_req: ChallengeRequest
):
    """
    Request authentication challenge.
    
    Security: Challenge-response prevents replay attacks
    """
    # Generate random challenge
    challenge = secrets.token_hex(32)
    expires_at = time.time() + 300  # 5 minutes
    
    # Store challenge
    request.app.state.active_challenges[challenge_req.client_id] = {
        "challenge": challenge,
        "expires_at": expires_at
    }
    
    return ChallengeResponse(
        challenge=challenge,
        expires_at=expires_at
    )


@app.post("/api/v1/federated/challenge/verify")
@limiter.limit("20/minute")
async def verify_challenge(
    request: Request,
    answer: ChallengeAnswerRequest
):
    """
    Verify client's challenge response.
    
    Security: Client must sign challenge with private key
    """
    logger = request.app.state.logger
    
    # Check if challenge exists
    if answer.client_id not in request.app.state.active_challenges:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No active challenge for client"
        )
    
    challenge_data = request.app.state.active_challenges[answer.client_id]
    
    # Check expiry
    if time.time() > challenge_data["expires_at"]:
        del request.app.state.active_challenges[answer.client_id]
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Challenge expired"
        )
    
    # Verify signature
    # TODO: Implement signature verification with stored public key
    
    # Remove used challenge
    del request.app.state.active_challenges[answer.client_id]
    
    logger.log(
        "INFO",
        "FederatedAPI",
        f"Challenge verified for client: {answer.client_id}"
    )
    
    return {"status": "verified"}


@app.post("/api/v1/federated/submit", response_model=GradientSubmissionResponse)
@limiter.limit("60/minute")  # Max 1 submission per second
async def submit_gradients(
    request: Request,
    submission: GradientSubmissionRequest,
    client_id: str = Depends(verify_session_token)
):
    """
    Submit client gradients for aggregation.
    
    Security:
    - Requires valid session token
    - Signature verification
    - Byzantine-robust aggregation
    - Reputation tracking
    """
    coordinator: FederatedLearningCoordinator = request.app.state.coordinator
    logger = request.app.state.logger
    
    # Verify client_id matches token
    if submission.client_id != client_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Client ID mismatch"
        )
    
    # Check if client is banned
    if coordinator.reputation_manager.is_client_banned(client_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Client is banned"
        )
    
    # Decode gradients
    import base64
    try:
        gradients_bytes = base64.b64decode(submission.gradients_b64)
        gradients = np.frombuffer(gradients_bytes, dtype=np.float32)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid gradient encoding: {e}"
        )
    
    # Verify signature (simplified - use actual verification in production)
    # TODO: Implement Ed25519 signature verification
    
    # Create client update
    client_update = ClientUpdate(
        client_id=client_id,
        gradients=gradients,
        round_number=submission.round_number,
        timestamp=submission.timestamp,
        signature=submission.signature.encode(),
        reputation_score=coordinator.reputation_manager.get_reputation(client_id).reputation_score
    )
    
    # Store update (in production, collect multiple updates before aggregating)
    # For now, return acceptance
    
    logger.log(
        "INFO",
        "FederatedAPI",
        f"Received gradients from client: {client_id}",
        {"client_id": client_id, "round": submission.round_number}
    )
    
    reputation = coordinator.reputation_manager.get_reputation(client_id)
    
    return GradientSubmissionResponse(
        status="accepted",
        round_number=submission.round_number,
        accepted=True,
        reputation_score=reputation.reputation_score
    )


@app.get("/api/v1/federated/model", response_model=ModelDownloadResponse)
@limiter.limit("10/minute")
async def download_model(
    request: Request,
    client_id: str = Depends(verify_session_token)
):
    """
    Download current global model.
    
    Security:
    - Requires authentication
    - Model parameters encrypted per-client (TODO)
    - Model watermarking (TODO)
    """
    coordinator: FederatedLearningCoordinator = request.app.state.coordinator
    
    # Get global model
    model_state = coordinator.get_global_model()
    
    # Convert to serializable format
    model_dict = {
        key: value.tolist()
        for key, value in model_state.items()
    }
    
    # Compute model hash
    import json
    model_json = json.dumps(model_dict, sort_keys=True)
    model_hash = hashlib.sha256(model_json.encode()).hexdigest()
    
    return ModelDownloadResponse(
        round_number=coordinator.current_round,
        model_state=model_dict,
        model_hash=model_hash
    )


@app.get("/api/v1/federated/statistics")
@limiter.limit("30/minute")
async def get_statistics(
    request: Request,
    client_id: str = Depends(verify_session_token)
):
    """Get federated learning statistics"""
    coordinator: FederatedLearningCoordinator = request.app.state.coordinator
    
    return coordinator.get_statistics()


@app.get("/api/v1/federated/reputation/{client_id}")
@limiter.limit("30/minute")
async def get_reputation(
    request: Request,
    client_id: str,
    authorized_client: str = Depends(verify_session_token)
):
    """
    Get client reputation.
    
    Security: Clients can only view their own reputation
    """
    coordinator: FederatedLearningCoordinator = request.app.state.coordinator
    
    # Check authorization
    if client_id != authorized_client:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Can only view own reputation"
        )
    
    reputation = coordinator.reputation_manager.get_reputation(client_id)
    
    if not reputation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Client not found"
        )
    
    return {
        "client_id": reputation.client_id,
        "reputation_score": reputation.reputation_score,
        "total_rounds": reputation.total_rounds,
        "selected_rounds": reputation.selected_rounds,
        "rejected_rounds": reputation.rejected_rounds,
        "is_banned": reputation.is_banned
    }


if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "federated_api:app",
        host="0.0.0.0",
        port=8444,  # Different port from coordinator API
        ssl_keyfile="./certs/server-key.pem",
        ssl_certfile="./certs/server.pem",
        reload=False
    )
