"""
Configuration Module with Secure Defaults
Implements secure configuration management with validation.
"""

from typing import Dict, Any
from pathlib import Path
import yaml
from dataclasses import dataclass


@dataclass
class SecurityConfig:
    """Security configuration with secure defaults"""
    
    # Cryptography
    enable_ed25519_signing: bool = True
    enable_event_attestation: bool = True
    enable_merkle_trees: bool = True
    
    # Storage
    encrypt_local_storage: bool = True
    use_hardware_keys: bool = True  # Use TPM if available
    aes_key_size: int = 256
    pbkdf2_iterations: int = 480_000
    
    # Communication
    enforce_mtls: bool = True
    tls_minimum_version: str = "TLSv1.3"
    enable_certificate_pinning: bool = True
    jwt_expiry_minutes: int = 5
    max_requests_per_minute: int = 60
    
    # Logging
    tamper_proof_logging: bool = True
    log_all_security_events: bool = True
    verify_log_integrity_on_startup: bool = True
    
    # Agent Security
    verify_agent_integrity: bool = True
    enable_anti_debugging: bool = True
    check_integrity_interval_seconds: int = 3600
    
    # Anomaly Detection
    isolation_forest_contamination: float = 0.01
    event_buffer_size: int = 100
    collection_interval_seconds: int = 30
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return self.__dict__
    
    @classmethod
    def from_yaml(cls, path: Path) -> 'SecurityConfig':
        """Load configuration from YAML file"""
        if not path.exists():
            # Return secure defaults if config file missing
            return cls()
        
        with open(path, 'r') as f:
            data = yaml.safe_load(f)
        
        return cls(**data.get('security', {}))
    
    def validate(self) -> bool:
        """
        Validate configuration for security compliance.
        
        Returns:
            True if configuration is secure
        """
        # Enforce minimum security requirements
        if not self.enable_ed25519_signing:
            print("[ERROR] Ed25519 signing must be enabled")
            return False
        
        if not self.encrypt_local_storage:
            print("[ERROR] Local storage encryption must be enabled")
            return False
        
        if self.aes_key_size < 256:
            print("[ERROR] AES key size must be at least 256 bits")
            return False
        
        if self.pbkdf2_iterations < 100_000:
            print("[ERROR] PBKDF2 iterations must be at least 100,000")
            return False
        
        if not self.enforce_mtls:
            print("[ERROR] mTLS must be enforced")
            return False
        
        if self.tls_minimum_version not in ["TLSv1.3"]:
            print("[ERROR] TLS 1.3 must be enforced")
            return False
        
        if self.jwt_expiry_minutes > 10:
            print("[WARNING] JWT expiry should be 5 minutes or less")
        
        return True
