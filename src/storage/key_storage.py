"""
Key Storage Provider Abstraction
Allows switching between Software-backed (AES-GCM) and Hardware-backed (TPM/HSM) key storage.
"""

from abc import ABC, abstractmethod
from typing import Tuple, Optional
import os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

class KeyStorageProvider(ABC):
    """Abstract base class for secure key storage"""
    
    @abstractmethod
    def save_keys(self, private_key_bytes: bytes, public_key_bytes: bytes) -> bool:
        """Securely save identity keys"""
        pass
        
    @abstractmethod
    def rotate_keys(self, new_private_bytes: bytes, new_public_bytes: bytes) -> bool:
        """Rotate to new keys, archiving the old ones"""
        pass

class SoftwareKeyStorage(KeyStorageProvider):
    """
    Software-backed key storage using AES-256-GCM.
    Uses device-specific derivation for encryption key.
    """
    
    def __init__(self, storage_path: Path, device_id: str):
        self.storage_path = storage_path
        self.device_id = device_id
        self.storage_path.mkdir(parents=True, exist_ok=True)
        self.keys_file = self.storage_path / "identity.enc"
        self.archive_dir = self.storage_path / "archive"
        self.archive_dir.mkdir(exist_ok=True)
        self._encryption_key = self._derive_device_key()
        
    def _derive_device_key(self) -> bytes:
        """Derive a persistent encryption key from device ID and fixed salt"""
        # In production, salt should be random and stored, or better yet, use DPAPI on Windows
        salt = b"static_salt_for_demo_purposes_only" 
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        return kdf.derive(self.device_id.encode())

    def save_keys(self, private_key_bytes: bytes, public_key_bytes: bytes) -> bool:
        try:
            return self._write_encrypted(self.keys_file, private_key_bytes, public_key_bytes)
        except Exception as e:
            print(f"Failed to save keys: {e}")
            return False
            
    def rotate_keys(self, new_private_bytes: bytes, new_public_bytes: bytes) -> bool:
        """
        Rotate keys:
        1. Load current keys
        2. Save current keys to archive with timestamp
        3. Save new keys to main identity file
        """
        try:
            # 1. Load current
            current = self.load_keys()
            if current:
                curr_priv, curr_pub = current
                # 2. Archive
                import time
                timestamp = int(time.time())
                archive_file = self.archive_dir / f"identity_{timestamp}.enc"
                self._write_encrypted(archive_file, curr_priv, curr_pub)
                
            # 3. Save new
            return self.save_keys(new_private_bytes, new_public_bytes)
            
        except Exception as e:
            print(f"Failed to rotate keys: {e}")
            return False

    def _write_encrypted(self, path: Path, priv: bytes, pub: bytes) -> bool:
        """Helper to write encrypted keys"""
        aesgcm = AESGCM(self._encryption_key)
        nonce = os.urandom(12)
        data = priv + b":::" + pub
        ciphertext = aesgcm.encrypt(nonce, data, None)
        
        # Ensure writable if exists
        if path.exists():
             os.chmod(path, 0o600)
             
        with open(path, 'wb') as f:
            f.write(nonce + ciphertext)
            
        # Set restrictive permissions
        try:
            os.chmod(path, 0o400)
        except Exception:
            pass
        return True

    def load_keys(self) -> Optional[Tuple[bytes, bytes]]:
        if not self.keys_file.exists():
            return None
            
        try:
            with open(self.keys_file, 'rb') as f:
                content = f.read()
            
            nonce = content[:12]
            ciphertext = content[12:]
            
            aesgcm = AESGCM(self._encryption_key)
            data = aesgcm.decrypt(nonce, ciphertext, None)
            
            private_bytes, public_bytes = data.split(b":::")
            return private_bytes, public_bytes
            
        except Exception as e:
            print(f"Failed to load keys: {e}")
            return None

class TPMKeyStorage(KeyStorageProvider):
    """
    Stub for Future TPM Implementation.
    Would use tpm2-pytss or Windows CNG to seal keys.
    """
    def __init__(self):
        print("WARNING: TPM Storage not yet implemented. Using stub.")
        
    def save_keys(self, private_key_bytes: bytes, public_key_bytes: bytes) -> bool:
        raise NotImplementedError("TPM support coming in Phase 4.1")
        
    def load_keys(self) -> Optional[Tuple[bytes, bytes]]:
        raise NotImplementedError("TPM support coming in Phase 4.1")
        
    def rotate_keys(self, new_private_bytes: bytes, new_public_bytes: bytes) -> bool:
        raise NotImplementedError("TPM support coming in Phase 4.1")
