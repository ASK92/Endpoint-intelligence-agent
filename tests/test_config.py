"""
Unit Tests for Security Configuration
Tests configuration loading, validation, and defaults
"""

import unittest
import tempfile
from pathlib import Path
import yaml
from endpoint_agent.config.security_config import SecurityConfig


class TestSecurityConfig(unittest.TestCase):
    """Test security configuration"""
    
    def test_default_config(self):
        """Test secure defaults"""
        config = SecurityConfig()
        
        # Verify secure defaults
        self.assertTrue(config.enable_ed25519_signing)
        self.assertTrue(config.enable_event_attestation)
        self.assertTrue(config.encrypt_local_storage)
        self.assertEqual(config.aes_key_size, 256)
        self.assertEqual(config.pbkdf2_iterations, 480_000)
        self.assertTrue(config.enforce_mtls)
        self.assertEqual(config.tls_minimum_version, "TLSv1.3")
        self.assertEqual(config.jwt_expiry_minutes, 5)
    
    def test_config_from_yaml(self):
        """Test loading configuration from YAML"""
        temp_dir = tempfile.mkdtemp()
        config_path = Path(temp_dir) / "config.yaml"
        
        config_data = {
            'security': {
                'enable_ed25519_signing': True,
                'aes_key_size': 256,
                'jwt_expiry_minutes': 10
            }
        }
        
        with open(config_path, 'w') as f:
            yaml.dump(config_data, f)
        
        config = SecurityConfig.from_yaml(config_path)
        
        self.assertTrue(config.enable_ed25519_signing)
        self.assertEqual(config.aes_key_size, 256)
        self.assertEqual(config.jwt_expiry_minutes, 10)
    
    def test_config_validation_passes(self):
        """Test configuration validation with secure settings"""
        config = SecurityConfig(
            enable_ed25519_signing=True,
            encrypt_local_storage=True,
            aes_key_size=256,
            pbkdf2_iterations=480_000,
            enforce_mtls=True,
            tls_minimum_version="TLSv1.3"
        )
        
        self.assertTrue(config.validate())
    
    def test_config_validation_fails_insecure_settings(self):
        """Test validation rejects insecure configurations"""
        # Test weak encryption
        config = SecurityConfig(aes_key_size=128)
        self.assertFalse(config.validate())
        
        # Test disabled signing
        config = SecurityConfig(enable_ed25519_signing=False)
        self.assertFalse(config.validate())
        
        # Test weak PBKDF2
        config = SecurityConfig(pbkdf2_iterations=10_000)
        self.assertFalse(config.validate())
    
    def test_config_to_dict(self):
        """Test configuration serialization"""
        config = SecurityConfig()
        config_dict = config.to_dict()
        
        self.assertIsInstance(config_dict, dict)
        self.assertIn('enable_ed25519_signing', config_dict)
        self.assertIn('aes_key_size', config_dict)


if __name__ == '__main__':
    unittest.main()
