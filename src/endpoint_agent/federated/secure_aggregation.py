"""
Secure Aggregation Protocol
Implements privacy-preserving gradient aggregation using Paillier homomorphic encryption.

Security: Server cannot see individual client gradients, only aggregated result.
"""

import numpy as np
from typing import List, Dict, Tuple
from phe import paillier
import pickle
import base64
import logging
from dataclasses import dataclass


@dataclass
class EncryptedGradient:
    """Encrypted gradient from client"""
    client_id: str
    encrypted_values: List[str]  # Base64-encoded ciphertexts
    round_number: int
    public_key_n: int  # Public key modulus


class SecureAggregationProtocol:
    """
    Secure aggregation using Paillier homomorphic encryption.
    
    Protocol:
    1. Coordinator generates key pair, sends public key to clients
    2. Clients encrypt gradients with public key
    3. Coordinator aggregates encrypted gradients (homomorphic addition)
    4. Coordinator decrypts only the sum (never sees individual gradients)
    
    Security Properties:
    - Individual gradients remain private
    - Coordinator learns only aggregated result
    - Resistant to honest-but-curious coordinator
    """
    
    def __init__(self, key_size: int = 2048):
        """
        Initialize secure aggregation protocol.
        
        Args:
            key_size: RSA key size for Paillier (2048 or 3072 for production)
        """
        # Generate Paillier key pair
        self.public_key, self.private_key = paillier.generate_paillier_keypair(
            n_length=key_size
        )
        
        logging.info(f"Secure Aggregation initialized with {key_size}-bit keys")
    
    def get_public_key(self) -> Dict[str, int]:
        """Export public key for clients"""
        return {
            'n': self.public_key.n,
            'g': self.public_key.g
        }
    
    def encrypt_gradients(self, gradients: np.ndarray, client_id: str, round_number: int) -> EncryptedGradient:
        """
        Client-side: Encrypt gradients using public key.
        
        Args:
            gradients: Flattened gradient vector
            client_id: Client identifier
            round_number: Training round number
            
        Returns:
            EncryptedGradient object
        """
        # Quantize gradients to integers (required for Paillier)
        # Multiply by scaling factor to preserve precision
        scaling_factor = 1e6
        quantized = (gradients * scaling_factor).astype(int)
        
        # Encrypt each gradient element
        encrypted_values = []
        for value in quantized:
            encrypted = self.public_key.encrypt(int(value))
            # Serialize ciphertext to base64
            ciphertext_bytes = pickle.dumps(encrypted)
            ciphertext_b64 = base64.b64encode(ciphertext_bytes).decode('utf-8')
            encrypted_values.append(ciphertext_b64)
        
        return EncryptedGradient(
            client_id=client_id,
            encrypted_values=encrypted_values,
            round_number=round_number,
            public_key_n=self.public_key.n
        )
    
    def aggregate_encrypted(
        self,
        encrypted_gradients: List[EncryptedGradient]
    ) -> np.ndarray:
        """
        Server-side: Aggregate encrypted gradients homomorphically.
        
        Security: Server never sees individual client gradients.
        
        Args:
            encrypted_gradients: List of encrypted client gradients
            
        Returns:
            Decrypted aggregated gradients
        """
        n_clients = len(encrypted_gradients)
        
        if n_clients == 0:
            raise ValueError("No encrypted gradients to aggregate")
        
        # Get gradient dimension from first client
        gradient_dim = len(encrypted_gradients[0].encrypted_values)
        
        # Initialize aggregated ciphertexts
        aggregated_encrypted = []
        
        for dim_idx in range(gradient_dim):
            # Deserialize first client's ciphertext
            first_ciphertext_b64 = encrypted_gradients[0].encrypted_values[dim_idx]
            first_ciphertext_bytes = base64.b64decode(first_ciphertext_b64)
            sum_encrypted = pickle.loads(first_ciphertext_bytes)
            
            # Homomorphically add other clients' ciphertexts
            for client_grad in encrypted_gradients[1:]:
                ciphertext_b64 = client_grad.encrypted_values[dim_idx]
                ciphertext_bytes = base64.b64decode(ciphertext_b64)
                encrypted_value = pickle.loads(ciphertext_bytes)
                
                # Homomorphic addition
                sum_encrypted = sum_encrypted + encrypted_value
            
            aggregated_encrypted.append(sum_encrypted)
        
        # Decrypt aggregated result
        scaling_factor = 1e6
        aggregated = np.array([
            self.private_key.decrypt(enc) / scaling_factor / n_clients
            for enc in aggregated_encrypted
        ])
        
        logging.info(f"Securely aggregated {n_clients} encrypted gradients")
        
        return aggregated


class SecretSharingAggregation:
    """
    Alternative: Additive secret sharing for secure aggregation.
    
    Faster than Paillier but requires all clients to participate.
    
    Protocol:
    1. Each client splits gradient into n shares
    2. Each client sends one share to each other client
    3. Each client computes local sum of received shares
    4. Coordinator aggregates local sums (reveals only global sum)
    """
    
    def __init__(self, n_clients: int):
        """Initialize secret sharing protocol"""
        self.n_clients = n_clients
        logging.info(f"Secret Sharing initialized for {n_clients} clients")
    
    def create_shares(self, gradients: np.ndarray) -> List[np.ndarray]:
        """
        Split gradients into additive secret shares.
        
        Args:
            gradients: Original gradient vector
            
        Returns:
            List of n_clients shares (sum = original gradients)
        """
        gradient_dim = len(gradients)
        
        # Generate n-1 random shares
        shares = [
            np.random.randn(gradient_dim) * np.std(gradients)
            for _ in range(self.n_clients - 1)
        ]
        
        # Last share ensures sum = original gradients
        last_share = gradients - np.sum(shares, axis=0)
        shares.append(last_share)
        
        return shares
    
    def reconstruct_from_shares(self, shares: List[np.ndarray]) -> np.ndarray:
        """Reconstruct gradients from shares"""
        return np.sum(shares, axis=0)
