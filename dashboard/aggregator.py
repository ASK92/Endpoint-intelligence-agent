"""
Centralized Dashboard Aggregator
Aggregates confirmed anomalies from all endpoints with zero-trust security
"""

import asyncio
import hashlib
import json
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from dataclasses import dataclass, asdict
import logging
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

from dashboard.encrypted_storage import EncryptedStorage
from dashboard.audit_logger import TamperProofAuditLogger
from dashboard.access_control import ZeroTrustAccessController


@dataclass
class ConfirmedAnomaly:
    """Confirmed anomaly from endpoint"""
    id: str
    endpoint_id: str
    timestamp: float
    anomaly_type: str
    severity: str  # critical, high, medium, low
    confidence: float
    event_chain: List[Dict]
    correlation_graph: Dict
    signature: bytes
    metadata: Dict


class DashboardAggregator:
    """
    Centralized aggregator for confirmed anomalies
    
    Security Features:
    - Cryptographic verification of all incoming events
    - End-to-end encryption
    - Tamper-proof audit logging
    - Rate limiting per endpoint
    - Honeytokens for compromise detection
    """
    
    def __init__(
        self,
        storage: EncryptedStorage,
        audit_logger: TamperProofAuditLogger,
        access_controller: ZeroTrustAccessController
    ):
        """Initialize aggregator with security components"""
        self.storage = storage
        self.audit = audit_logger
        self.access_controller = access_controller
        self.logger = logging.getLogger(__name__)
        
        # Endpoint public keys for signature verification
        self.endpoint_public_keys: Dict[str, ed25519.Ed25519PublicKey] = {}
        
        # Rate limiting: track submissions per endpoint
        self.submission_counts: Dict[str, List[float]] = {}
        self.rate_limit_window = 60  # seconds
        self.rate_limit_max = 100  # max submissions per window
        
        # Honeytokens: fake anomalies to detect compromise
        self.honeytokens: Dict[str, Dict] = {}
        self._generate_honeytokens()
    
    def register_endpoint(self, endpoint_id: str, public_key_bytes: bytes):
        """
        Register endpoint's public key for signature verification
        
        Args:
            endpoint_id: Unique endpoint identifier
            public_key_bytes: Ed25519 public key bytes
        """
        try:
            public_key = ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes)
            self.endpoint_public_keys[endpoint_id] = public_key
            
            self.audit.log_event(
                action="endpoint_registered",
                endpoint_id=endpoint_id,
                timestamp=datetime.utcnow().isoformat()
            )
            
            self.logger.info(f"Registered endpoint: {endpoint_id}")
        except Exception as e:
            self.logger.error(f"Failed to register endpoint {endpoint_id}: {e}")
            raise ValueError(f"Invalid public key for endpoint {endpoint_id}")
    
    async def ingest_anomaly(
        self,
        anomaly_data: Dict,
        analyst_id: Optional[str] = None
    ) -> Dict:
        """
        Ingest confirmed anomaly from endpoint
        
        Security checks:
        1. Cryptographic signature verification
        2. Schema validation
        3. Rate limiting
        4. Duplicate detection
        
        Args:
            anomaly_data: Raw anomaly data from endpoint
            analyst_id: ID of analyst submitting (for audit trail)
            
        Returns:
            Dict with ingestion result and anomaly ID
        """
        try:
            # Step 1: Verify signature
            anomaly = self._parse_and_verify(anomaly_data)
            
            # Step 2: Check rate limit
            if not self._check_rate_limit(anomaly.endpoint_id):
                self.audit.log_event(
                    action="rate_limit_exceeded",
                    endpoint_id=anomaly.endpoint_id,
                    timestamp=datetime.utcnow().isoformat()
                )
                raise ValueError(f"Rate limit exceeded for endpoint {anomaly.endpoint_id}")
            
            # Step 3: Check for duplicates
            if await self._is_duplicate(anomaly):
                self.logger.warning(f"Duplicate anomaly detected: {anomaly.id}")
                return {
                    "status": "duplicate",
                    "anomaly_id": anomaly.id
                }
            
            # Step 4: Store encrypted
            await self.storage.store_anomaly(anomaly)
            
            # Step 5: Audit log
            self.audit.log_event(
                action="anomaly_ingested",
                anomaly_id=anomaly.id,
                endpoint_id=anomaly.endpoint_id,
                severity=anomaly.severity,
                analyst_id=analyst_id,
                timestamp=datetime.utcnow().isoformat()
            )
            
            # Step 6: Check for correlation opportunities
            await self._trigger_correlation(anomaly)
            
            self.logger.info(f"Ingested anomaly {anomaly.id} from endpoint {anomaly.endpoint_id}")
            
            return {
                "status": "success",
                "anomaly_id": anomaly.id,
                "severity": anomaly.severity
            }
            
        except InvalidSignature:
            self.logger.error(f"Invalid signature for anomaly from {anomaly_data.get('endpoint_id')}")
            self.audit.log_event(
                action="signature_verification_failed",
                endpoint_id=anomaly_data.get('endpoint_id'),
                timestamp=datetime.utcnow().isoformat(),
                severity="critical"
            )
            raise ValueError("Cryptographic verification failed")
        
        except Exception as e:
            self.logger.error(f"Failed to ingest anomaly: {e}")
            raise
    
    def _parse_and_verify(self, anomaly_data: Dict) -> ConfirmedAnomaly:
        """
        Parse and cryptographically verify anomaly data
        
        Args:
            anomaly_data: Raw anomaly data with signature
            
        Returns:
            Verified ConfirmedAnomaly object
            
        Raises:
            InvalidSignature: If signature verification fails
            ValueError: If data format is invalid
        """
        # Extract fields
        endpoint_id = anomaly_data.get('endpoint_id')
        if not endpoint_id or endpoint_id not in self.endpoint_public_keys:
            raise ValueError(f"Unknown endpoint: {endpoint_id}")
        
        # Get public key
        public_key = self.endpoint_public_keys[endpoint_id]
        
        # Extract signature
        signature = bytes.fromhex(anomaly_data.get('signature', ''))
        
        # Create canonical message for verification
        message_data = {
            'id': anomaly_data['id'],
            'endpoint_id': endpoint_id,
            'timestamp': anomaly_data['timestamp'],
            'anomaly_type': anomaly_data['anomaly_type'],
            'severity': anomaly_data['severity'],
            'confidence': anomaly_data['confidence']
        }
        message = json.dumps(message_data, sort_keys=True).encode('utf-8')
        
        # Verify signature
        public_key.verify(signature, message)
        
        # Parse into ConfirmedAnomaly
        anomaly = ConfirmedAnomaly(
            id=anomaly_data['id'],
            endpoint_id=endpoint_id,
            timestamp=anomaly_data['timestamp'],
            anomaly_type=anomaly_data['anomaly_type'],
            severity=anomaly_data['severity'],
            confidence=anomaly_data['confidence'],
            event_chain=anomaly_data.get('event_chain', []),
            correlation_graph=anomaly_data.get('correlation_graph', {}),
            signature=signature,
            metadata=anomaly_data.get('metadata', {})
        )
        
        return anomaly
    
    def _check_rate_limit(self, endpoint_id: str) -> bool:
        """
        Check if endpoint has exceeded rate limit
        
        Args:
            endpoint_id: Endpoint to check
            
        Returns:
            True if within limit, False if exceeded
        """
        now = datetime.utcnow().timestamp()
        
        # Initialize if first submission
        if endpoint_id not in self.submission_counts:
            self.submission_counts[endpoint_id] = []
        
        # Remove old submissions outside window
        cutoff = now - self.rate_limit_window
        self.submission_counts[endpoint_id] = [
            ts for ts in self.submission_counts[endpoint_id]
            if ts > cutoff
        ]
        
        # Check count
        if len(self.submission_counts[endpoint_id]) >= self.rate_limit_max:
            return False
        
        # Add current submission
        self.submission_counts[endpoint_id].append(now)
        return True
    
    async def _is_duplicate(self, anomaly: ConfirmedAnomaly) -> bool:
        """
        Check if anomaly is duplicate of recent submission
        
        Args:
            anomaly: Anomaly to check
            
        Returns:
            True if duplicate, False otherwise
        """
        # Check storage for recent anomalies with same ID
        recent_anomalies = await self.storage.query_anomalies(
            filters={
                'endpoint_id': anomaly.endpoint_id,
                'timestamp_after': anomaly.timestamp - 300  # 5 minute window
            }
        )
        
        for existing in recent_anomalies:
            if existing['id'] == anomaly.id:
                return True
        
        return False
    
    async def _trigger_correlation(self, anomaly: ConfirmedAnomaly):
        """
        Trigger correlation analysis for new anomaly
        
        This checks if the anomaly correlates with other recent anomalies
        to detect multi-host attacks
        
        Args:
            anomaly: Newly ingested anomaly
        """
        # Query recent anomalies (last 24 hours)
        recent_anomalies = await self.storage.query_anomalies(
            filters={
                'timestamp_after': datetime.utcnow().timestamp() - 86400,
                'severity__in': ['critical', 'high']
            }
        )
        
        # Simple correlation: same attack type across multiple hosts
        same_type_count = sum(
            1 for a in recent_anomalies
            if a['anomaly_type'] == anomaly.anomaly_type
            and a['endpoint_id'] != anomaly.endpoint_id
        )
        
        if same_type_count >= 3:
            # Potential multi-host attack
            self.audit.log_event(
                action="correlation_detected",
                anomaly_id=anomaly.id,
                anomaly_type=anomaly.anomaly_type,
                affected_endpoints=same_type_count + 1,
                severity="critical",
                timestamp=datetime.utcnow().isoformat()
            )
            
            self.logger.warning(
                f"Correlation detected: {anomaly.anomaly_type} "
                f"on {same_type_count + 1} endpoints"
            )
    
    def _generate_honeytokens(self):
        """
        Generate fake anomalies (honeytokens) to detect dashboard compromise
        
        If an analyst accesses these fake anomalies, it triggers an alert
        """
        self.honeytokens = {
            f"honeytoken-{i}": {
                "id": f"honeytoken-{i}",
                "endpoint_id": f"fake-endpoint-{i}",
                "anomaly_type": "credential_dump",
                "severity": "critical",
                "confidence": 0.99,
                "is_honeytoken": True
            }
            for i in range(10)
        }
        
        self.logger.info(f"Generated {len(self.honeytokens)} honeytokens")
    
    async def check_honeytoken_access(self, anomaly_id: str, analyst_id: str):
        """
        Check if accessed anomaly is a honeytoken
        
        Args:
            anomaly_id: ID of accessed anomaly
            analyst_id: ID of analyst who accessed it
        """
        if anomaly_id in self.honeytokens:
            # ALERT: Honeytoken accessed!
            self.audit.log_event(
                action="honeytoken_accessed",
                anomaly_id=anomaly_id,
                analyst_id=analyst_id,
                severity="critical",
                timestamp=datetime.utcnow().isoformat()
            )
            
            self.logger.critical(
                f"SECURITY ALERT: Honeytoken {anomaly_id} "
                f"accessed by analyst {analyst_id}"
            )
            
            # Trigger incident response
            await self._trigger_compromise_response(analyst_id)
    
    async def _trigger_compromise_response(self, analyst_id: str):
        """
        Automated response to suspected dashboard compromise
        
        Actions:
        1. Revoke analyst's access immediately
        2. Alert security team
        3. Freeze all data exports
        4. Snapshot current state for forensics
        
        Args:
            analyst_id: Suspected compromised analyst
        """
        # Revoke access
        await self.access_controller.revoke_access(
            analyst_id=analyst_id,
            reason="honeytoken_access"
        )
        
        # Alert security team (implement notification logic)
        self.logger.critical(f"COMPROMISE DETECTED: Analyst {analyst_id} access revoked")
        
        # Freeze exports
        await self.access_controller.set_global_export_freeze(enabled=True)
        
        # Create forensic snapshot
        await self.storage.create_forensic_snapshot(f"compromise-{analyst_id}")
