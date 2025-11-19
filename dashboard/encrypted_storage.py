"""
Encrypted Storage with Field-Level Encryption
PostgreSQL with row-level security and AES-256-GCM encryption
"""

import json
import secrets
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import asyncpg
from dataclasses import asdict


class EncryptedStorage:
    """
    Encrypted anomaly storage with field-level encryption
    
    Security Features:
    - AES-256-GCM encryption for all sensitive fields
    - Per-tenant encryption keys
    - Row-level security in PostgreSQL
    - Data masking based on analyst role
    - Automatic data retention and deletion
    """
    
    def __init__(
        self,
        db_pool: asyncpg.Pool,
        master_key: bytes,
        retention_days: int = 90
    ):
        """
        Initialize encrypted storage
        
        Args:
            db_pool: PostgreSQL connection pool
            master_key: Master encryption key (32 bytes)
            retention_days: Days to retain anomalies before deletion
        """
        self.db = db_pool
        self.master_key = master_key
        self.retention_days = retention_days
        
        # Per-tenant keys (derived from master key)
        self.tenant_keys: Dict[str, bytes] = {}
    
    async def initialize(self):
        """Initialize database schema with encryption"""
        async with self.db.acquire() as conn:
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS anomalies (
                    id VARCHAR(100) PRIMARY KEY,
                    endpoint_id VARCHAR(100) NOT NULL,
                    tenant_id VARCHAR(100) NOT NULL,
                    timestamp TIMESTAMPTZ NOT NULL,
                    anomaly_type VARCHAR(100) NOT NULL,
                    severity VARCHAR(20) NOT NULL,
                    confidence FLOAT NOT NULL,
                    
                    -- Encrypted fields (BYTEA)
                    event_chain_encrypted BYTEA NOT NULL,
                    correlation_graph_encrypted BYTEA NOT NULL,
                    metadata_encrypted BYTEA NOT NULL,
                    
                    -- Signature for verification
                    signature BYTEA NOT NULL,
                    
                    -- Timestamps
                    created_at TIMESTAMPTZ DEFAULT NOW(),
                    expires_at TIMESTAMPTZ NOT NULL,
                    
                    -- Indexes
                    CONSTRAINT fk_endpoint FOREIGN KEY (endpoint_id) 
                        REFERENCES endpoints(id) ON DELETE CASCADE
                );
                
                CREATE INDEX IF NOT EXISTS idx_anomalies_timestamp 
                ON anomalies(timestamp);
                
                CREATE INDEX IF NOT EXISTS idx_anomalies_endpoint 
                ON anomalies(endpoint_id);
                
                CREATE INDEX IF NOT EXISTS idx_anomalies_severity 
                ON anomalies(severity);
                
                CREATE INDEX IF NOT EXISTS idx_anomalies_expires 
                ON anomalies(expires_at);
                
                -- Enable row-level security
                ALTER TABLE anomalies ENABLE ROW LEVEL SECURITY;
                
                -- Policy: analysts can only see their tenant's data
                CREATE POLICY tenant_isolation ON anomalies
                FOR SELECT
                USING (tenant_id = current_setting('app.current_tenant_id', TRUE));
            """)
            
            # Endpoints table
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS endpoints (
                    id VARCHAR(100) PRIMARY KEY,
                    tenant_id VARCHAR(100) NOT NULL,
                    hostname VARCHAR(255),
                    ip_address INET,
                    public_key BYTEA NOT NULL,
                    registered_at TIMESTAMPTZ DEFAULT NOW(),
                    last_seen TIMESTAMPTZ
                );
                
                CREATE INDEX IF NOT EXISTS idx_endpoints_tenant 
                ON endpoints(tenant_id);
            """)
    
    async def store_anomaly(self, anomaly):
        """
        Store anomaly with field-level encryption
        
        Args:
            anomaly: ConfirmedAnomaly object
        """
        # Get tenant ID from endpoint
        tenant_id = await self._get_tenant_id(anomaly.endpoint_id)
        
        # Get or create tenant key
        tenant_key = await self._get_tenant_key(tenant_id)
        cipher = AESGCM(tenant_key)
        
        # Encrypt sensitive fields
        event_chain_encrypted = self._encrypt_field(
            cipher,
            json.dumps(anomaly.event_chain)
        )
        
        correlation_graph_encrypted = self._encrypt_field(
            cipher,
            json.dumps(anomaly.correlation_graph)
        )
        
        metadata_encrypted = self._encrypt_field(
            cipher,
            json.dumps(anomaly.metadata)
        )
        
        # Calculate expiration
        expires_at = datetime.fromtimestamp(
            anomaly.timestamp
        ) + timedelta(days=self.retention_days)
        
        # Store in database
        async with self.db.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO anomalies (
                    id, endpoint_id, tenant_id, timestamp,
                    anomaly_type, severity, confidence,
                    event_chain_encrypted, correlation_graph_encrypted,
                    metadata_encrypted, signature, expires_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                ON CONFLICT (id) DO NOTHING
                """,
                anomaly.id,
                anomaly.endpoint_id,
                tenant_id,
                datetime.fromtimestamp(anomaly.timestamp),
                anomaly.anomaly_type,
                anomaly.severity,
                anomaly.confidence,
                event_chain_encrypted,
                correlation_graph_encrypted,
                metadata_encrypted,
                anomaly.signature,
                expires_at
            )
    
    async def query_anomalies(
        self,
        tenant_id: str,
        analyst_role: str,
        filters: Optional[Dict] = None,
        limit: int = 100
    ) -> List[Dict]:
        """
        Query anomalies with decryption and role-based masking
        
        Args:
            tenant_id: Tenant identifier
            analyst_role: Role of requesting analyst (for masking)
            filters: Query filters (timestamp, severity, etc.)
            limit: Maximum results to return
            
        Returns:
            List of decrypted anomalies with masking applied
        """
        # Build query
        query = """
            SELECT * FROM anomalies
            WHERE tenant_id = $1
        """
        params = [tenant_id]
        param_index = 2
        
        # Apply filters
        if filters:
            if 'timestamp_after' in filters:
                query += f" AND timestamp >= ${param_index}"
                params.append(datetime.fromtimestamp(filters['timestamp_after']))
                param_index += 1
            
            if 'severity__in' in filters:
                query += f" AND severity = ANY(${param_index})"
                params.append(filters['severity__in'])
                param_index += 1
            
            if 'endpoint_id' in filters:
                query += f" AND endpoint_id = ${param_index}"
                params.append(filters['endpoint_id'])
                param_index += 1
        
        query += f" ORDER BY timestamp DESC LIMIT {limit}"
        
        # Execute query with tenant context
        async with self.db.acquire() as conn:
            await conn.execute(
                "SET app.current_tenant_id = $1",
                tenant_id
            )
            
            rows = await conn.fetch(query, *params)
        
        # Decrypt and mask results
        tenant_key = await self._get_tenant_key(tenant_id)
        cipher = AESGCM(tenant_key)
        
        results = []
        for row in rows:
            # Decrypt fields
            event_chain = json.loads(
                self._decrypt_field(cipher, row['event_chain_encrypted'])
            )
            correlation_graph = json.loads(
                self._decrypt_field(cipher, row['correlation_graph_encrypted'])
            )
            metadata = json.loads(
                self._decrypt_field(cipher, row['metadata_encrypted'])
            )
            
            # Apply role-based masking
            if analyst_role == 'junior_analyst':
                # Mask sensitive fields for junior analysts
                metadata = self._mask_sensitive_fields(metadata)
            
            result = {
                'id': row['id'],
                'endpoint_id': row['endpoint_id'],
                'timestamp': row['timestamp'].timestamp(),
                'anomaly_type': row['anomaly_type'],
                'severity': row['severity'],
                'confidence': row['confidence'],
                'event_chain': event_chain,
                'correlation_graph': correlation_graph,
                'metadata': metadata
            }
            
            results.append(result)
        
        return results
    
    async def delete_expired_anomalies(self) -> int:
        """
        Delete anomalies past retention period
        
        Returns:
            Number of anomalies deleted
        """
        async with self.db.acquire() as conn:
            result = await conn.execute(
                """
                DELETE FROM anomalies
                WHERE expires_at < NOW()
                """
            )
            
            # Parse result like "DELETE 42"
            deleted_count = int(result.split()[-1])
            return deleted_count
    
    async def create_forensic_snapshot(self, snapshot_id: str):
        """
        Create forensic snapshot of all data for investigation
        
        Args:
            snapshot_id: Unique snapshot identifier
        """
        async with self.db.acquire() as conn:
            # Create snapshot table
            await conn.execute(
                f"""
                CREATE TABLE forensic_snapshot_{snapshot_id} AS
                SELECT * FROM anomalies;
                """
            )
            
            # Also snapshot audit log
            await conn.execute(
                f"""
                CREATE TABLE forensic_audit_{snapshot_id} AS
                SELECT * FROM audit_log;
                """
            )
    
    async def _get_tenant_id(self, endpoint_id: str) -> str:
        """Get tenant ID for endpoint"""
        async with self.db.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT tenant_id FROM endpoints WHERE id = $1",
                endpoint_id
            )
            
            if not row:
                raise ValueError(f"Unknown endpoint: {endpoint_id}")
            
            return row['tenant_id']
    
    async def _get_tenant_key(self, tenant_id: str) -> bytes:
        """Get or derive tenant-specific encryption key"""
        if tenant_id not in self.tenant_keys:
            # Derive key from master key + tenant ID
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
            
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=tenant_id.encode()
            )
            self.tenant_keys[tenant_id] = hkdf.derive(self.master_key)
        
        return self.tenant_keys[tenant_id]
    
    def _encrypt_field(self, cipher: AESGCM, plaintext: str) -> bytes:
        """Encrypt field with AES-GCM"""
        nonce = secrets.token_bytes(12)
        ciphertext = cipher.encrypt(nonce, plaintext.encode(), None)
        return nonce + ciphertext
    
    def _decrypt_field(self, cipher: AESGCM, encrypted: bytes) -> str:
        """Decrypt field with AES-GCM"""
        nonce = encrypted[:12]
        ciphertext = encrypted[12:]
        plaintext = cipher.decrypt(nonce, ciphertext, None)
        return plaintext.decode()
    
    def _mask_sensitive_fields(self, metadata: Dict) -> Dict:
        """Mask sensitive fields for junior analysts"""
        masked = metadata.copy()
        
        # Mask usernames
        if 'username' in masked:
            masked['username'] = self._mask_string(masked['username'])
        
        # Mask IP addresses
        if 'ip_address' in masked:
            masked['ip_address'] = self._mask_ip(masked['ip_address'])
        
        # Mask hostnames
        if 'hostname' in masked:
            masked['hostname'] = self._mask_string(masked['hostname'])
        
        return masked
    
    def _mask_string(self, value: str) -> str:
        """Mask string (keep first 2 chars)"""
        if len(value) <= 2:
            return "**"
        return value[:2] + "*" * (len(value) - 2)
    
    def _mask_ip(self, ip: str) -> str:
        """Mask IP address (keep first octet)"""
        parts = ip.split('.')
        if len(parts) == 4:
            return f"{parts[0]}.***.***.***"
        return "***"
