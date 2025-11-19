"""
Security Integration Tests
Simulates malicious event injection attempts and security attacks.
"""

import unittest
import tempfile
from pathlib import Path
import time
import base64
from endpoint_agent.coordinator.event_validator import (
    EventValidator, EventSchema, SignedEvent, EndpointReputation
)
from endpoint_agent.coordinator.rbac_controller import RBACController, Role, Permission
from endpoint_agent.crypto.attestor import CryptographicEventAttestor
from endpoint_agent.audit.tamper_proof_logger import TamperProofLogger


class TestEventInjectionDefense(unittest.TestCase):
    """Test defenses against malicious event injection"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.temp_dir = tempfile.mkdtemp()
        self.attestor = CryptographicEventAttestor()
        self.logger = TamperProofLogger(
            Path(self.temp_dir) / "audit.db",
            self.attestor
        )
        self.validator = EventValidator(self.logger)
        
        # Register test endpoint
        self.device_id = "test-device-001"
        self.validator.register_endpoint(
            self.device_id,
            self.attestor.export_public_key()
        )
    
    def test_invalid_signature_rejected(self):
        """Test that events with invalid signatures are rejected"""
        event_data = {
            'event_id': 'test-001',
            'device_id': self.device_id,
            'timestamp': time.time(),
            'event_type': 'test',
            'source_process': 'test.exe',
            'target_entity': 'target',
            'user_context': 'testuser',
            'network_destination': None,
            'metadata': {},
            'previous_event_hash': '',
            'sequence_number': 0
        }
        
        # Create fake signature
        fake_signature = base64.b64encode(b'fake_signature').decode('utf-8')
        
        signed_event = SignedEvent(
            event=event_data,
            signature=fake_signature
        )
        
        # Should reject
        is_valid, validated_event, error = self.validator.validate_event(signed_event)
        
        self.assertFalse(is_valid)
        self.assertIn("Invalid signature", error)
    
    def test_replay_attack_detected(self):
        """Test detection of replayed events"""
        # Create and submit valid event
        event_data = {
            'event_id': 'test-002',
            'device_id': self.device_id,
            'timestamp': time.time(),
            'event_type': 'test',
            'source_process': 'test.exe',
            'target_entity': 'target',
            'user_context': 'testuser',
            'network_destination': None,
            'metadata': {},
            'previous_event_hash': '',
            'sequence_number': 0
        }
        
        # Sign with valid key
        import json
        event_json = json.dumps(event_data, sort_keys=True).encode('utf-8')
        import hashlib
        event_hash = hashlib.sha3_512(event_json).hexdigest()
        signature = self.attestor.private_key.sign(event_hash.encode('utf-8'))
        
        signed_event = SignedEvent(
            event=event_data,
            signature=base64.b64encode(signature).decode('utf-8')
        )
        
        # First submission should succeed
        is_valid, _, _ = self.validator.validate_event(signed_event)
        self.assertTrue(is_valid)
        
        # Replay attack: submit same event again (same sequence number)
        event_data_replay = event_data.copy()
        event_data_replay['event_id'] = 'test-002-replay'
        event_data_replay['sequence_number'] = 0  # Same sequence!
        
        event_json = json.dumps(event_data_replay, sort_keys=True).encode('utf-8')
        event_hash = hashlib.sha3_512(event_json).hexdigest()
        signature = self.attestor.private_key.sign(event_hash.encode('utf-8'))
        
        signed_event_replay = SignedEvent(
            event=event_data_replay,
            signature=base64.b64encode(signature).decode('utf-8')
        )
        
        # Should reject replay
        is_valid, _, error = self.validator.validate_event(signed_event_replay)
        self.assertFalse(is_valid)
        self.assertIn("sequence", error.lower())
    
    def test_malicious_payload_sanitized(self):
        """Test that malicious payloads are sanitized"""
        event_data = {
            'event_id': 'test-003',
            'device_id': self.device_id,
            'timestamp': time.time(),
            'event_type': 'test',
            'source_process': '<script>alert("xss")</script>',  # XSS attempt
            'target_entity': 'target',
            'user_context': 'testuser',
            'network_destination': None,
            'metadata': {},
            'previous_event_hash': '',
            'sequence_number': 0
        }
        
        # Sign and submit
        import json
        event_json = json.dumps(event_data, sort_keys=True).encode('utf-8')
        import hashlib
        event_hash = hashlib.sha3_512(event_json).hexdigest()
        signature = self.attestor.private_key.sign(event_hash.encode('utf-8'))
        
        signed_event = SignedEvent(
            event=event_data,
            signature=base64.b64encode(signature).decode('utf-8')
        )
        
        is_valid, validated_event, _ = self.validator.validate_event(signed_event)
        
        if is_valid:
            # Verify sanitization
            self.assertNotIn('<script>', validated_event.source_process)
            self.assertIn('&lt;', validated_event.source_process)  # Should be escaped
    
    def test_oversized_metadata_rejected(self):
        """Test that events with oversized metadata are rejected"""
        event_data = {
            'event_id': 'test-004',
            'device_id': self.device_id,
            'timestamp': time.time(),
            'event_type': 'test',
            'source_process': 'test.exe',
            'target_entity': 'target',
            'user_context': 'testuser',
            'network_destination': None,
            'metadata': {'large_data': 'x' * 20_000},  # >10KB
            'previous_event_hash': '',
            'sequence_number': 0
        }
        
        import json
        event_json = json.dumps(event_data, sort_keys=True).encode('utf-8')
        import hashlib
        event_hash = hashlib.sha3_512(event_json).hexdigest()
        signature = self.attestor.private_key.sign(event_hash.encode('utf-8'))
        
        signed_event = SignedEvent(
            event=event_data,
            signature=base64.b64encode(signature).decode('utf-8')
        )
        
        # Should reject
        is_valid, _, error = self.validator.validate_event(signed_event)
        self.assertFalse(is_valid)
        self.assertIn("too large", error.lower())
    
    def test_reputation_system_quarantine(self):
        """Test that reputation system quarantines bad endpoints"""
        reputation = EndpointReputation()
        
        # Simulate multiple violations
        for _ in range(10):
            reputation.update_score(self.device_id, -0.1, "test_violation")
        
        # Should be quarantined
        self.assertTrue(reputation.is_quarantined(self.device_id))
        
        # Score should be very low
        self.assertLess(reputation.get_score(self.device_id), 0.3)


class TestRBACSecuri(unittest.TestCase):
    """Test RBAC and authentication security"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.temp_dir = tempfile.mkdtemp()
        self.attestor = CryptographicEventAttestor()
        self.logger = TamperProofLogger(
            Path(self.temp_dir) / "audit.db",
            self.attestor
        )
        self.rbac = RBACController(self.logger)
    
    def test_rate_limiting_blocks_brute_force(self):
        """Test that rate limiting prevents brute force attacks"""
        # Create test user
        self.rbac.create_user("testuser", "password123", Role.VIEWER)
        
        # Simulate failed login attempts
        for i in range(5):
            result = self.rbac.authenticate_user("testuser", "wrong_password")
            self.assertIsNone(result)
        
        # 6th attempt should be rate limited
        from fastapi import HTTPException
        with self.assertRaises(HTTPException) as context:
            self.rbac.authenticate_user("testuser", "wrong_password")
        
        self.assertEqual(context.exception.status_code, 429)
    
    def test_permission_enforcement(self):
        """Test that permission checks are enforced"""
        # Create users with different roles
        viewer = self.rbac.create_user("viewer", "pass123", Role.VIEWER)
        admin = self.rbac.create_user("admin", "pass123", Role.ADMIN)
        
        # Viewer should NOT have admin permissions
        self.assertFalse(
            self.rbac.has_permission(viewer, Permission.MANAGE_USERS)
        )
        
        # Admin should have all permissions
        self.assertTrue(
            self.rbac.has_permission(admin, Permission.MANAGE_USERS)
        )
    
    def test_jwt_token_expiry(self):
        """Test that JWT tokens expire correctly"""
        from datetime import timedelta
        
        # Create short-lived token (1 second)
        token = self.rbac.create_access_token(
            data={"sub": "testuser", "role": "viewer"},
            expires_delta=timedelta(seconds=1)
        )
        
        # Wait for expiry
        time.sleep(2)
        
        # Token should be expired
        from jose import jwt, JWTError
        from endpoint_agent.coordinator.rbac_controller import SECRET_KEY, ALGORITHM
        
        with self.assertRaises(JWTError):
            jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])


class TestCorrelationEngineSecurity(unittest.TestCase):
    """Test correlation engine security features"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.temp_dir = tempfile.mkdtemp()
        self.attestor = CryptographicEventAttestor()
        self.logger = TamperProofLogger(
            Path(self.temp_dir) / "audit.db",
            self.attestor
        )
        self.validator = EventValidator(self.logger)
        
        from endpoint_agent.coordinator.correlation_engine import CorrelationEngine
        self.correlation_engine = CorrelationEngine(
            self.logger,
            self.validator,
            max_nodes=100  # Small limit for testing
        )
    
    def test_graph_size_limiting(self):
        """Test that graph size is limited to prevent DoS"""
        # Add events until limit reached
        for i in range(150):
            event = {
                'event_id': f'test-{i}',
                'device_id': f'device-{i}',
                'timestamp': time.time(),
                'event_type': 'test',
                'source_process': 'test.exe',
                'target_entity': 'target',
                'user_context': 'testuser',
                'network_destination': None,
                'metadata': {},
                'previous_event_hash': '',
                'sequence_number': i
            }
            
            self.correlation_engine.add_event_to_graph(event)
        
        # Graph should have pruned old nodes
        self.assertLessEqual(
            self.correlation_engine.graph.number_of_nodes(),
            100
        )
    
    def test_query_rate_limiting(self):
        """Test that graph queries are rate limited"""
        # Exhaust query quota
        for _ in range(1001):
            self.correlation_engine.query_graph(
                'neighbors',
                {'node_id': 'test'},
                limit=10
            )
        
        # Next query should be blocked
        results = self.correlation_engine.query_graph(
            'neighbors',
            {'node_id': 'test'},
            limit=10
        )
        
        self.assertEqual(len(results), 0)  # Blocked


if __name__ == '__main__':
    unittest.main()
