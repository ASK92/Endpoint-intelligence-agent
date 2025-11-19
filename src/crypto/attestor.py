"""
Cryptographic Event Attestation Module
Implements EdDSA (Ed25519) signing for event integrity and non-repudiation.
Security Assumptions: Private keys stored in TPM or encrypted key storage.
Threat Model: Protects against event forgery, replay attacks, and tampering.
"""

import hashlib
import json
import time
from typing import Dict, Any, Optional, List, Tuple
from dataclasses import dataclass, asdict
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
import base64


@dataclass
class SecurityEvent:
    """Canonical security event structure"""
    event_id: str
    timestamp: float
    event_type: str
    source_process: str
    target_entity: str
    user_context: str
    network_destination: Optional[str]
    metadata: Dict[str, Any]
    previous_event_hash: str
    sequence_number: int


class CryptographicEventAttestor:
    """
    Implements cryptographic attestation for security events using Ed25519.
    Provides event signing, verification, and Merkle tree batch validation.
    
    Security Properties:
    - Strongly Binding Signatures (SBS): Binds signature to both message and public key
    - Sequential hash chaining: Each event references previous event hash
    - Non-repudiation: Events cannot be denied by signer
    """
    
    def __init__(self, private_key: Optional[Ed25519PrivateKey] = None):
        """
        Initialize attestor with private key.
        
        Args:
            private_key: Ed25519 private key. If None, generates new key pair.
        
        Security: In production, retrieve key from TPM or secure key storage.
        """
        if private_key is None:
            self.private_key = Ed25519PrivateKey.generate()
        else:
            self.private_key = private_key
            
        self.public_key = self.private_key.public_key()
        self.last_event_hash: str = ""
        self.sequence_counter: int = 0
        
    def sign_event(self, event: SecurityEvent) -> Tuple[bytes, str]:
        """
        Sign security event with Ed25519 digital signature.
        
        Args:
            event: SecurityEvent to sign
            
        Returns:
            Tuple of (signature_bytes, event_hash)
            
        Security:
        - Uses SHA3-512 for collision resistance
        - Includes timestamp to prevent replay attacks
        - Sequential hash chain prevents event reordering
        """
        # Serialize event to canonical JSON (sorted keys for determinism)
        event_json = json.dumps(asdict(event), sort_keys=True).encode('utf-8')
        
        # Compute SHA3-512 hash of event
        event_hash = hashlib.sha3_512(event_json).hexdigest()
        
        # Sign the hash with Ed25519 private key
        signature = self.private_key.sign(event_hash.encode('utf-8'))
        
        return signature, event_hash
    
    def verify_event_signature(
        self,
        event: SecurityEvent,
        signature: bytes,
        public_key: Ed25519PublicKey
    ) -> bool:
        """
        Verify Ed25519 signature on security event.
        
        Args:
            event: SecurityEvent to verify
            signature: Digital signature bytes
            public_key: Public key of signer
            
        Returns:
            True if signature is valid, False otherwise
            
        Security: Performs all RFC 8032 validation checks
        """
        try:
            # Reconstruct event hash
            event_json = json.dumps(asdict(event), sort_keys=True).encode('utf-8')
            event_hash = hashlib.sha3_512(event_json).hexdigest()
            
            # Verify signature
            public_key.verify(signature, event_hash.encode('utf-8'))
            return True
            
        except InvalidSignature:
            return False
        except Exception as e:
            # Fail closed: any error in verification = invalid signature
            print(f"[SECURITY] Signature verification error: {e}")
            return False
    
    def sign_event_dict(self, event_dict: Dict[str, Any]) -> Tuple[str, str]:
        """
        Sign a dictionary representation of an event.
        
        Args:
            event_dict: Dictionary containing event data
            
        Returns:
            Tuple of (base64_signature, event_hash)
        """
        # Serialize event to canonical JSON (sorted keys for determinism)
        event_json = json.dumps(event_dict, sort_keys=True).encode('utf-8')
        
        # Compute SHA3-512 hash of event
        event_hash = hashlib.sha3_512(event_json).hexdigest()
        
        # Sign the hash with Ed25519 private key
        signature = self.private_key.sign(event_hash.encode('utf-8'))
        
        # Return base64-encoded signature and hash
        return base64.b64encode(signature).decode('utf-8'), event_hash
    
    def verify_hash_chain(
        self,
        events: List[Tuple[SecurityEvent, bytes]],
        public_key: Ed25519PublicKey
    ) -> bool:
        """
        Verify sequential hash chain integrity across multiple events.
        
        Args:
            events: List of (SecurityEvent, signature) tuples
            public_key: Public key of signer
            
        Returns:
            True if entire chain is valid
            
        Security: Detects event reordering, insertion, or deletion attacks
        """
        previous_hash = ""
        
        for i, (event, signature) in enumerate(events):
            # Verify signature
            if not self.verify_event_signature(event, signature, public_key):
                print(f"[SECURITY] Invalid signature on event {i}")
                return False
            
            # Verify sequence number
            if event.sequence_number != i:
                print(f"[SECURITY] Sequence number mismatch: expected {i}, got {event.sequence_number}")
                return False
            
            # Verify hash chain
            if event.previous_event_hash != previous_hash:
                print(f"[SECURITY] Hash chain broken at event {i}")
                return False
            
            # Compute hash for next iteration
            event_json = json.dumps(asdict(event), sort_keys=True).encode('utf-8')
            previous_hash = hashlib.sha3_512(event_json).hexdigest()
        
        return True
    
    def create_merkle_tree(
        self,
        events: List[SecurityEvent]
    ) -> Tuple[str, List[List[str]]]:
        """
        Build Merkle tree for batch event verification.
        
        Args:
            events: List of security events
            
        Returns:
            Tuple of (root_hash, tree_levels)
            
        Security: Enables efficient verification of event inclusion
        """
        if not events:
            return "", []
        
        # Leaf level: hash of each event
        current_level = []
        for event in events:
            event_json = json.dumps(asdict(event), sort_keys=True).encode('utf-8')
            leaf_hash = hashlib.sha3_512(event_json).hexdigest()
            current_level.append(leaf_hash)
        
        tree_levels = [current_level]
        
        # Build tree bottom-up
        while len(current_level) > 1:
            next_level = []
            
            # Process pairs
            for i in range(0, len(current_level), 2):
                if i + 1 < len(current_level):
                    # Combine two hashes
                    combined = (current_level[i] + current_level[i+1]).encode('utf-8')
                    parent_hash = hashlib.sha3_512(combined).hexdigest()
                else:
                    # Odd number: promote last hash
                    parent_hash = current_level[i]
                
                next_level.append(parent_hash)
            
            tree_levels.append(next_level)
            current_level = next_level
        
        root_hash = current_level[0]
        return root_hash, tree_levels
    
    def export_public_key(self) -> bytes:
        """Export public key in PEM format"""
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    
    def export_private_key_encrypted(self, password: bytes) -> bytes:
        """
        Export private key encrypted with password.
        
        Security: Use strong password derived from TPM or hardware key.
        """
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password)
        )
