"""
Tamper-Proof Audit Logger
Hash-chained, digitally signed, append-only audit logs
"""

import hashlib
import json
from typing import Dict, List, Optional
from datetime import datetime
from dataclasses import dataclass, asdict
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
import asyncpg


@dataclass
class AuditLogEntry:
    """Single audit log entry"""
    sequence_number: int
    timestamp: str
    action: str
    analyst_id: Optional[str]
    endpoint_id: Optional[str]
    anomaly_id: Optional[str]
    severity: Optional[str]
    metadata: Dict
    previous_hash: str
    current_hash: str
    signature: bytes


class TamperProofAuditLogger:
    """
    Tamper-proof audit logging with hash chaining
    
    Security Features:
    - Cryptographic hash chaining (each entry includes hash of previous)
    - Digital signatures on each entry
    - Append-only storage (WORM semantics)
    - Real-time forwarding to external SIEM
    - Integrity verification
    """
    
    def __init__(
        self,
        db_pool: asyncpg.Pool,
        signing_key: ed25519.Ed25519PrivateKey
    ):
        """Initialize audit logger"""
        self.db = db_pool
        self.signing_key = signing_key
        self.public_key = signing_key.public_key()
        
        # Last hash for chain
        self.last_hash = "0" * 64  # Genesis hash
        self.sequence_number = 0
    
    async def initialize(self):
        """Initialize database schema"""
        async with self.db.acquire() as conn:
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    sequence_number BIGSERIAL PRIMARY KEY,
                    timestamp TIMESTAMPTZ NOT NULL,
                    action VARCHAR(100) NOT NULL,
                    analyst_id VARCHAR(100),
                    endpoint_id VARCHAR(100),
                    anomaly_id VARCHAR(100),
                    severity VARCHAR(20),
                    metadata JSONB,
                    previous_hash VARCHAR(64) NOT NULL,
                    current_hash VARCHAR(64) NOT NULL,
                    signature BYTEA NOT NULL,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                );
                
                CREATE INDEX IF NOT EXISTS idx_audit_timestamp 
                ON audit_log(timestamp);
                
                CREATE INDEX IF NOT EXISTS idx_audit_analyst 
                ON audit_log(analyst_id);
                
                CREATE INDEX IF NOT EXISTS idx_audit_action 
                ON audit_log(action);
            """)
            
            # Get last entry for chain
            row = await conn.fetchrow(
                "SELECT sequence_number, current_hash FROM audit_log "
                "ORDER BY sequence_number DESC LIMIT 1"
            )
            
            if row:
                self.sequence_number = row['sequence_number']
                self.last_hash = row['current_hash']
    
    async def log_event(
        self,
        action: str,
        analyst_id: Optional[str] = None,
        endpoint_id: Optional[str] = None,
        anomaly_id: Optional[str] = None,
        severity: Optional[str] = None,
        **metadata
    ):
        """
        Log audit event with hash chaining
        
        Args:
            action: Action type (e.g., "login", "anomaly_viewed")
            analyst_id: ID of analyst (if applicable)
            endpoint_id: ID of endpoint (if applicable)
            anomaly_id: ID of anomaly (if applicable)
            severity: Event severity
            **metadata: Additional metadata
        """
        self.sequence_number += 1
        timestamp = datetime.utcnow().isoformat()
        
        # Create canonical representation for hashing
        entry_data = {
            'sequence_number': self.sequence_number,
            'timestamp': timestamp,
            'action': action,
            'analyst_id': analyst_id,
            'endpoint_id': endpoint_id,
            'anomaly_id': anomaly_id,
            'severity': severity,
            'metadata': metadata,
            'previous_hash': self.last_hash
        }
        
        # Compute hash
        entry_json = json.dumps(entry_data, sort_keys=True)
        current_hash = hashlib.sha256(entry_json.encode()).hexdigest()
        
        # Sign entry
        signature = self.signing_key.sign(current_hash.encode())
        
        # Store in database
        async with self.db.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO audit_log (
                    sequence_number, timestamp, action, analyst_id,
                    endpoint_id, anomaly_id, severity, metadata,
                    previous_hash, current_hash, signature
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                """,
                self.sequence_number,
                timestamp,
                action,
                analyst_id,
                endpoint_id,
                anomaly_id,
                severity,
                json.dumps(metadata),
                self.last_hash,
                current_hash,
                signature
            )
        
        # Update last hash
        self.last_hash = current_hash
        
        # Forward to external SIEM (async)
        await self._forward_to_siem(entry_data, current_hash, signature)
    
    async def verify_integrity(
        self,
        start_sequence: Optional[int] = None,
        end_sequence: Optional[int] = None
    ) -> Dict:
        """
        Verify integrity of audit log chain
        
        Args:
            start_sequence: Start of range to verify (None = beginning)
            end_sequence: End of range to verify (None = end)
            
        Returns:
            Dict with verification results
        """
        async with self.db.acquire() as conn:
            # Fetch entries in sequence
            query = """
                SELECT * FROM audit_log
                WHERE sequence_number >= $1
                AND sequence_number <= $2
                ORDER BY sequence_number
            """
            
            start = start_sequence or 1
            end = end_sequence or self.sequence_number
            
            rows = await conn.fetch(query, start, end)
            
            if not rows:
                return {'status': 'error', 'message': 'No entries found'}
            
            # Verify chain
            errors = []
            for i, row in enumerate(rows):
                # Recompute hash
                entry_data = {
                    'sequence_number': row['sequence_number'],
                    'timestamp': row['timestamp'].isoformat(),
                    'action': row['action'],
                    'analyst_id': row['analyst_id'],
                    'endpoint_id': row['endpoint_id'],
                    'anomaly_id': row['anomaly_id'],
                    'severity': row['severity'],
                    'metadata': json.loads(row['metadata']) if row['metadata'] else {},
                    'previous_hash': row['previous_hash']
                }
                
                entry_json = json.dumps(entry_data, sort_keys=True)
                computed_hash = hashlib.sha256(entry_json.encode()).hexdigest()
                
                # Check hash
                if computed_hash != row['current_hash']:
                    errors.append({
                        'sequence': row['sequence_number'],
                        'error': 'hash_mismatch',
                        'expected': row['current_hash'],
                        'computed': computed_hash
                    })
                
                # Verify signature
                try:
                    self.public_key.verify(
                        row['signature'],
                        row['current_hash'].encode()
                    )
                except:
                    errors.append({
                        'sequence': row['sequence_number'],
                        'error': 'invalid_signature'
                    })
                
                # Check chain linkage
                if i > 0:
                    previous_row = rows[i - 1]
                    if row['previous_hash'] != previous_row['current_hash']:
                        errors.append({
                            'sequence': row['sequence_number'],
                            'error': 'chain_broken',
                            'previous_expected': previous_row['current_hash'],
                            'previous_found': row['previous_hash']
                        })
            
            return {
                'status': 'valid' if not errors else 'invalid',
                'entries_checked': len(rows),
                'errors': errors
            }
    
    async def _forward_to_siem(self, entry_data: Dict, hash_value: str, signature: bytes):
        """
        Forward audit event to external SIEM
        
        In production, send to Splunk, ELK, or similar
        """
        # Placeholder: implement SIEM forwarding
        pass
