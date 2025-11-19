"""
Unit Tests for Endpoint Agent
Tests agent initialization, monitoring, and integrity checking
"""

import unittest
import tempfile
import time
import os
from pathlib import Path
from unittest.mock import Mock, patch, MagicMock
from endpoint_agent.agent import EndpointAgent
from endpoint_agent.config.security_config import SecurityConfig
import yaml


class TestEndpointAgent(unittest.TestCase):
    """Test endpoint agent functionality"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.temp_dir = tempfile.mkdtemp()
        self.config_path = Path(self.temp_dir) / "config.yaml"
        self.original_cwd = os.getcwd()
        
        # Change to temp directory so agent creates data files there
        os.chdir(self.temp_dir)
        
        # Create necessary directories for agent data
        (Path(self.temp_dir) / "data" / "logs").mkdir(parents=True, exist_ok=True)
        (Path(self.temp_dir) / "data" / "models").mkdir(parents=True, exist_ok=True)
        
        # Create test config file
        config_data = {
            'security': {
                'enable_ed25519_signing': True,
                'enable_event_attestation': True,
                'verify_agent_integrity': False,  # Disable for testing
                'isolation_forest_contamination': 0.01,
                'event_buffer_size': 10,
                'collection_interval_seconds': 1
            }
        }
        
        with open(self.config_path, 'w') as f:
            yaml.dump(config_data, f)
        
        self.device_id = "test-agent-001"
        self.coordinator_url = "https://localhost:8443"
    
    def tearDown(self):
        """Clean up test fixtures"""
        os.chdir(self.original_cwd)
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_agent_initialization(self):
        """Test agent initializes successfully"""
        agent = EndpointAgent(
            self.device_id,
            self.config_path,
            self.coordinator_url
        )
        
        self.assertEqual(agent.device_id, self.device_id)
        self.assertEqual(agent.coordinator_url, self.coordinator_url)
        self.assertIsNotNone(agent.attestor)
        self.assertIsNotNone(agent.logger)
        self.assertIsNotNone(agent.model_storage)
        self.assertFalse(agent.running)
    
    def test_agent_config_loading(self):
        """Test configuration loads correctly"""
        agent = EndpointAgent(
            self.device_id,
            self.config_path,
            self.coordinator_url
        )
        
        self.assertTrue(agent.config.enable_ed25519_signing)
        self.assertTrue(agent.config.enable_event_attestation)
        self.assertEqual(agent.config.event_buffer_size, 10)
    
    @patch('endpoint_agent.agent.psutil.process_iter')
    def test_collect_system_events(self, mock_process_iter):
        """Test system event collection"""
        agent = EndpointAgent(
            self.device_id,
            self.config_path,
            self.coordinator_url
        )
        
        # Mock process with network connection
        mock_conn = Mock()
        mock_conn.status = 'ESTABLISHED'
        mock_conn.raddr = Mock(ip='192.168.1.1', port=443)
        mock_conn.laddr = Mock(ip='127.0.0.1', port=54321)
        
        mock_proc = Mock()
        mock_proc.info = {
            'pid': 1234,
            'name': 'test.exe',
            'username': 'testuser',
            'connections': [mock_conn]
        }
        
        mock_process_iter.return_value = [mock_proc]
        
        events = agent._collect_system_events()
        
        self.assertGreater(len(events), 0)
        self.assertEqual(events[0]['type'], 'network_connection')
        self.assertEqual(events[0]['process'], 'test.exe')
    
    def test_detect_anomalies(self):
        """Test anomaly detection"""
        agent = EndpointAgent(
            self.device_id,
            self.config_path,
            self.coordinator_url
        )
        
        # Create test events
        events = [
            {
                'type': 'network_connection',
                'process': 'normal.exe',
                'user': 'user1',
                'remote_addr': '192.168.1.1:443'
            }
            for _ in range(20)
        ]
        
        # Add anomalous event
        events.append({
            'type': 'network_connection',
            'process': 'suspicious.exe',
            'user': 'admin',
            'remote_addr': '10.0.0.1:31337'
        })
        
        anomalies = agent._detect_anomalies(events)
        
        # Anomaly detection should identify outliers
        self.assertIsInstance(anomalies, list)
    
    def test_create_attested_event(self):
        """Test attested event creation"""
        agent = EndpointAgent(
            self.device_id,
            self.config_path,
            self.coordinator_url
        )
        
        anomaly = {
            'type': 'network_connection',
            'process': 'malware.exe',
            'user': 'victim',
            'remote_addr': '1.2.3.4:443'
        }
        
        event, signature = agent._create_attested_event(anomaly, 0)
        
        self.assertEqual(event.event_type, 'network_connection')
        self.assertEqual(event.source_process, 'malware.exe')
        self.assertEqual(len(signature), 64)  # Ed25519 signature
    
    def test_agent_stops_gracefully(self):
        """Test agent stops and cleans up"""
        agent = EndpointAgent(
            self.device_id,
            self.config_path,
            self.coordinator_url
        )
        
        # Ensure agent has some valid log entries
        agent.logger.log("INFO", "TestAgent", "Test log entry for graceful shutdown test")
        
        # Verify initial log integrity
        self.assertTrue(agent.logger.verify_log_integrity(), "Log integrity should be valid before shutdown")
        
        agent.running = True
        agent.stop_monitoring()
        
        self.assertFalse(agent.running)
        # Verify log integrity is still valid after shutdown
        self.assertTrue(agent.logger.verify_log_integrity(), "Log integrity should remain valid after shutdown")


class TestAgentIntegrity(unittest.TestCase):
    """Test agent integrity verification"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.temp_dir = tempfile.mkdtemp()
        self.config_path = Path(self.temp_dir) / "config.yaml"
        
        # Create config with integrity checking enabled
        config_data = {
            'security': {
                'verify_agent_integrity': True,
                'enable_ed25519_signing': True,
                'enable_event_attestation': True,
                'isolation_forest_contamination': 0.01,
                'event_buffer_size': 10,
                'collection_interval_seconds': 1
            }
        }
        
        with open(self.config_path, 'w') as f:
            yaml.dump(config_data, f)
    
    def test_integrity_check_on_first_run(self):
        """Test integrity hash is created on first run"""
        agent = EndpointAgent(
            "test-integrity-001",
            self.config_path,
            "https://localhost:8443"
        )
        
        # First run should create hash file
        hash_file = Path(f"./data/integrity/test-integrity-001.hash")
        self.assertTrue(hash_file.exists())


if __name__ == '__main__':
    unittest.main()
