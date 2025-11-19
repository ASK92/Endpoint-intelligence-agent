"""
Integration Tests
Tests interaction between multiple components
"""

import unittest
import tempfile
import numpy as np
from pathlib import Path
from crypto.attestor import CryptographicEventAttestor, SecurityEvent
from audit.tamper_proof_logger import TamperProofLogger  # UPDATED
from storage.secure_model_storage import SecureModelStorage


class TestIntegration(unittest.TestCase):
    """Test integration between components"""
    
    def setUp(self):
        """Set up integrated test environment"""
        self.temp_dir = tempfile.mkdtemp()
        self.attestor = CryptographicEventAttestor()
        self.logger = TamperProofLogger(
            Path(self.temp_dir) / "audit.db",
            self.attestor
        )
        self.storage = SecureModelStorage(
            Path(self.temp_dir) / "models",
            "integration-test-device",
            self.logger
        )
    
    def test_complete_workflow(self):
        """Test complete workflow: create events, log, save model"""
        # Create and sign events
        events = []
        for i in range(3):
            event = SecurityEvent(
                event_id=f"integ-{i}",
                timestamp=1000.0 + i,
                event_type="test",
                source_process="test.exe",
                target_entity="target",
                user_context="testuser",
                network_destination=None,
                metadata={'index': i},
                previous_event_hash=self.attestor.last_event_hash,
                sequence_number=i
            )
            
            sig, event_hash = self.attestor.sign_event(event)
            self.attestor.last_event_hash = event_hash
            
            events.append((event, sig))
            
            # Log event
            self.logger.log(
                "INFO",
                "EventProcessor",
                f"Processed event {i}",
                {'event_id': event.event_id}
            )
        
        # Verify event chain
        self.assertTrue(self.attestor.verify_hash_chain(events, self.attestor.public_key))
        
        # Verify log integrity
        self.assertTrue(self.logger.verify_log_integrity())
        
        # Save model based on events
        model_weights = {'processed_events': np.array([len(events)])}
        version = self.storage.save_model(model_weights, {'event_count': len(events)})
        
        # Load and verify
        loaded = self.storage.load_model(version)
        self.assertEqual(loaded['metadata']['event_count'], 3)
        
        # Check logs recorded everything
        logs = self.logger.get_logs(limit=10)
        self.assertGreaterEqual(len(logs), 3)  # At least 3 event logs + init logs


if __name__ == '__main__':
    unittest.main()
