"""
Unit Tests for Cryptographic Event Attestor
Tests Ed25519 signing, hash chains, and Merkle trees
"""

import unittest
import time
from crypto.attestor import CryptographicEventAttestor, SecurityEvent


class TestCryptographicEventAttestor(unittest.TestCase):
    """Test cryptographic attestation functionality"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.attestor = CryptographicEventAttestor()
    
    def test_event_signing(self):
        """Test Ed25519 event signing"""
        event = SecurityEvent(
            event_id="test-001",
            timestamp=time.time(),
            event_type="network_connection",
            source_process="test.exe",
            target_entity="192.168.1.1:443",
            user_context="testuser",
            network_destination="192.168.1.1:443",
            metadata={},
            previous_event_hash="",
            sequence_number=0
        )
        
        signature, event_hash = self.attestor.sign_event(event)
        
        # Verify signature length (Ed25519 signatures are 64 bytes)
        self.assertEqual(len(signature), 64)
        
        # Verify signature is valid
        self.assertTrue(
            self.attestor.verify_event_signature(
                event,
                signature,
                self.attestor.public_key
            )
        )
    
    def test_signature_verification_fails_on_tampered_event(self):
        """Test that signature verification fails on modified events"""
        event = SecurityEvent(
            event_id="test-002",
            timestamp=time.time(),
            event_type="file_access",
            source_process="malware.exe",
            target_entity="/etc/passwd",
            user_context="root",
            network_destination=None,
            metadata={},
            previous_event_hash="",
            sequence_number=0
        )
        
        signature, event_hash = self.attestor.sign_event(event)
        
        # Tamper with event
        event.source_process = "legitimate.exe"
        
        # Verification should fail
        self.assertFalse(
            self.attestor.verify_event_signature(
                event,
                signature,
                self.attestor.public_key
            )
        )
    
    def test_hash_chain_verification(self):
        """Test sequential hash chain integrity"""
        events = []
        signatures = []
        
        for i in range(5):
            event = SecurityEvent(
                event_id=f"test-{i}",
                timestamp=time.time(),
                event_type="test",
                source_process="test.exe",
                target_entity="test",
                user_context="testuser",
                network_destination=None,
                metadata={'index': i},
                previous_event_hash=self.attestor.last_event_hash,
                sequence_number=i
            )
            
            signature, event_hash = self.attestor.sign_event(event)
            self.attestor.last_event_hash = event_hash
            self.attestor.sequence_counter = i + 1
            
            events.append(event)
            signatures.append(signature)
        
        # Verify entire chain
        event_sig_pairs = list(zip(events, signatures))
        self.assertTrue(
            self.attestor.verify_hash_chain(
                event_sig_pairs,
                self.attestor.public_key
            )
        )
    
    def test_hash_chain_detects_tampering(self):
        """Test that hash chain detects event tampering"""
        events = []
        signatures = []
        
        for i in range(5):
            event = SecurityEvent(
                event_id=f"test-{i}",
                timestamp=time.time(),
                event_type="test",
                source_process="test.exe",
                target_entity="test",
                user_context="testuser",
                network_destination=None,
                metadata={},
                previous_event_hash=self.attestor.last_event_hash,
                sequence_number=i
            )
            
            signature, event_hash = self.attestor.sign_event(event)
            self.attestor.last_event_hash = event_hash
            
            events.append(event)
            signatures.append(signature)
        
        # Tamper with middle event's hash chain
        events[2].previous_event_hash = "tampered_hash"
        
        # Verification should fail
        event_sig_pairs = list(zip(events, signatures))
        self.assertFalse(
            self.attestor.verify_hash_chain(
                event_sig_pairs,
                self.attestor.public_key
            )
        )
    
    def test_merkle_tree_construction(self):
        """Test Merkle tree batch verification"""
        events = []
        for i in range(10):
            event = SecurityEvent(
                event_id=f"test-{i}",
                timestamp=time.time(),
                event_type="test",
                source_process="test.exe",
                target_entity="test",
                user_context="testuser",
                network_destination=None,
                metadata={'batch_id': i},
                previous_event_hash="",
                sequence_number=i
            )
            events.append(event)
        
        root_hash, tree_levels = self.attestor.create_merkle_tree(events)
        
        # Verify root hash exists
        self.assertIsNotNone(root_hash)
        self.assertGreater(len(root_hash), 0)
        
        # Verify root hash is deterministic
        root_hash2, _ = self.attestor.create_merkle_tree(events)
        self.assertEqual(root_hash, root_hash2)
        
        # Verify tree has correct number of levels
        # 10 events -> 10, 5, 3, 2, 1 = 5 levels
        self.assertEqual(len(tree_levels), 5)
    
    def test_public_key_export(self):
        """Test public key export in PEM format"""
        public_key_pem = self.attestor.export_public_key()
        
        # Verify PEM format
        self.assertIn(b'-----BEGIN PUBLIC KEY-----', public_key_pem)
        self.assertIn(b'-----END PUBLIC KEY-----', public_key_pem)
    
    def test_private_key_encrypted_export(self):
        """Test encrypted private key export"""
        password = b"test_password_123"
        encrypted_key = self.attestor.export_private_key_encrypted(password)
        
        # Verify encryption (should be PEM format with encryption header)
        self.assertIn(b'-----BEGIN ENCRYPTED PRIVATE KEY-----', encrypted_key)
        self.assertIn(b'-----END ENCRYPTED PRIVATE KEY-----', encrypted_key)


if __name__ == '__main__':
    unittest.main()
