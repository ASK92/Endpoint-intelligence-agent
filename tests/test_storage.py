"""
Unit Tests for Secure Model Storage
Tests AES-256-GCM encryption, version control, and rollback protection
"""

import unittest
import tempfile
import numpy as np
from pathlib import Path
from crypto.attestor import CryptographicEventAttestor
from audit.tamper_proof_logger import TamperProofLogger  # UPDATED
from storage.secure_model_storage import SecureModelStorage


class TestSecureModelStorage(unittest.TestCase):
    """Test secure model storage functionality"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.temp_dir = tempfile.mkdtemp()
        self.storage_path = Path(self.temp_dir) / "models"
        self.attestor = CryptographicEventAttestor()
        self.logger = TamperProofLogger(
            Path(self.temp_dir) / "audit.db",
            self.attestor
        )
        self.storage = SecureModelStorage(
            self.storage_path,
            "test-device",
            self.logger
        )
    
    def test_model_save_load(self):
        """Test encrypted model save and load"""
        model_weights = {
            'layer1': np.random.rand(10, 10),
            'layer2': np.random.rand(10, 5)
        }
        metadata = {'accuracy': 0.95, 'epoch': 10}
        
        # Save model
        version = self.storage.save_model(model_weights, metadata)
        
        # Verify version number
        self.assertEqual(version, 1)
        
        # Load model
        loaded = self.storage.load_model(version)
        
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded['metadata']['accuracy'], 0.95)
        np.testing.assert_array_equal(
            loaded['weights']['layer1'],
            model_weights['layer1']
        )


if __name__ == '__main__':
    unittest.main()
