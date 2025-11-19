"""
Comprehensive Tests for New Coordinator Components
Tests all new coordinator modules for functionality and integration
"""

import pytest
import sys
import tempfile
import shutil
from pathlib import Path
from unittest.mock import Mock, patch
import time
import hashlib
import json

# Add src to path
sys.path.insert(0, 'src')

from endpoint_agent.coordinator.event_validator import EventValidator, EndpointReputation, SignedEvent
from endpoint_agent.coordinator.correlation_engine import CorrelationEngine, EdgeType, GraphMetrics
from endpoint_agent.coordinator.deception_handler import DeceptionSignalHandler, DeceptionAsset, DeceptionAssetType
from endpoint_agent.coordinator.rbac_controller import RBACController, User, Role
from endpoint_agent.coordinator.secure_graph_storage import SecureGraphStorage
from crypto.attestor import CryptographicEventAttestor
from audit.tamper_proof_logger import TamperProofLogger


class TestEventValidator:
    """Test event validation and reputation management"""
    
    def setup_method(self):
        """Set up test environment"""
        self.temp_dir = tempfile.mkdtemp()
        self.log_path = Path(self.temp_dir) / "test_audit.db"
        self.attestor = CryptographicEventAttestor()
        self.logger = TamperProofLogger(self.log_path, self.attestor)
        self.validator = EventValidator(self.logger)
    
    def teardown_method(self):
        """Clean up test environment"""
        shutil.rmtree(self.temp_dir)
    
    def test_event_validation_success(self):
        """Test successful event validation"""
        # Create a valid signed event
        event_data = {
            "event_id": "test-001",
            "device_id": "endpoint-001",
            "timestamp": time.time(),
            "event_type": "file_access",
            "source_process": "notepad.exe",
            "target_entity": "document.txt",
            "user_context": "admin",
            "network_destination": "",
            "metadata": {"action": "read"},
            "previous_event_hash": "",
            "sequence_number": 1
        }
        
        # Sign the event
        signature, event_hash = self.attestor.sign_event_dict(event_data)
        
        signed_event = SignedEvent(
            event=event_data,
            signature=signature
        )
        
        # Validate the event
        result = self.validator.validate_event_signature(signed_event, self.attestor.public_key)
        assert result is True
    
    def test_event_validation_failure(self):
        """Test event validation with invalid signature"""
        event_data = {
            "event_id": "test-002",
            "device_id": "endpoint-002",
            "timestamp": time.time(),
            "event_type": "file_access",
            "source_process": "notepad.exe",
            "target_entity": "document.txt",
            "user_context": "admin",
            "network_destination": "",
            "metadata": {"action": "read"},
            "previous_event_hash": "",
            "sequence_number": 1
        }
        
        # Create invalid signature (valid base64 but wrong signature)
        signed_event = SignedEvent(
            event=event_data,
            signature="aW52YWxpZFNpZ25hdHVyZQ=="  # "invalidSignature" in base64
        )
        
        # Validation should fail
        result = self.validator.validate_event_signature(signed_event, self.attestor.public_key)
        assert result is False
    
    def test_endpoint_reputation(self):
        """Test endpoint reputation tracking"""
        reputation = EndpointReputation()
        device_id = "endpoint-test"
        
        # Initial score should be 1.0 (trusted)
        assert reputation.get_score(device_id) == 1.0
        assert not reputation.is_quarantined(device_id)
        
        # Decrease reputation
        reputation.update_score(device_id, -0.3, "suspicious_activity")
        assert reputation.get_score(device_id) == 0.7
        assert not reputation.is_quarantined(device_id)
        
        # Further decrease to trigger quarantine
        reputation.update_score(device_id, -0.4, "malware_detected")
        assert abs(reputation.get_score(device_id) - 0.3) < 0.001  # Use floating point tolerance
        assert reputation.is_quarantined(device_id)


class TestCorrelationEngine:
    """Test correlation engine functionality"""
    
    def setup_method(self):
        """Set up test environment"""
        self.temp_dir = tempfile.mkdtemp()
        self.log_path = Path(self.temp_dir) / "test_audit.db"
        self.attestor = CryptographicEventAttestor()
        self.logger = TamperProofLogger(self.log_path, self.attestor)
        self.validator = EventValidator(self.logger)
        self.engine = CorrelationEngine(self.logger, self.validator)
    
    def teardown_method(self):
        """Clean up test environment"""
        shutil.rmtree(self.temp_dir)
    
    def test_event_addition(self):
        """Test adding events to correlation graph"""
        event = {
            "event_id": "corr-001",
            "device_id": "endpoint-001",
            "timestamp": time.time(),
            "event_type": "process_start",
            "source_process": "cmd.exe",
            "target_entity": "powershell.exe",
            "user_context": "admin",
            "network_destination": "",
            "metadata": {"pid": 1234},
            "previous_event_hash": "",
            "sequence_number": 1
        }
        
        result = self.engine.add_event_to_graph(event)
        assert result is True
        
        # Check graph has nodes
        stats = self.engine.get_statistics()
        assert stats['node_count'] > 0
        assert stats['event_buffer_size'] == 1
    
    def test_graph_metrics(self):
        """Test graph metrics functionality"""
        metrics = GraphMetrics(max_nodes=1000, max_queries_per_minute=100)
        
        # Test size limits
        mock_graph = Mock()
        mock_graph.number_of_nodes.return_value = 500
        mock_graph.number_of_edges.return_value = 200
        assert metrics.check_size_limits(mock_graph) is True
        
        mock_graph.number_of_nodes.return_value = 1500
        mock_graph.number_of_edges.return_value = 200
        assert metrics.check_size_limits(mock_graph) is False


class TestDeceptionHandler:
    """Test deception detection and handling"""
    
    def setup_method(self):
        """Set up test environment"""
        self.temp_dir = tempfile.mkdtemp()
        self.log_path = Path(self.temp_dir) / "test_audit.db"
        self.attestor = CryptographicEventAttestor()
        self.logger = TamperProofLogger(self.log_path, self.attestor)
        self.handler = DeceptionSignalHandler(self.logger, self.attestor.private_key)
    
    def teardown_method(self):
        """Clean up test environment"""
        shutil.rmtree(self.temp_dir)
    
    def test_deception_asset_registration(self):
        """Test registering deception assets"""
        asset = DeceptionAsset(
            asset_id="honeypot-001",
            asset_type=DeceptionAssetType.HONEYPOT,
            location="192.168.1.100",
            description="Test honeypot server",
            metadata={"port": 22, "service": "ssh"},
            created_at=time.time()
        )
        
        self.handler.register_asset(asset)
        assert "honeypot-001" in self.handler.assets
        assert self.handler.assets["honeypot-001"].asset_type == DeceptionAssetType.HONEYPOT
    
    def test_deception_interaction_detection(self):
        """Test detecting deception interactions"""
        # Register honeypot
        asset = DeceptionAsset(
            asset_id="honeypot-ssh",
            asset_type=DeceptionAssetType.HONEYPOT,
            location="192.168.1.101",
            description="SSH honeypot",
            metadata={"port": 22, "service": "ssh"},
            created_at=time.time()
        )
        self.handler.register_asset(asset)
        
        # Create event targeting honeypot
        event = {
            "event_id": "deception-001",
            "device_id": "attacker-001",
            "event_type": "network_connection",
            "target_entity": "honeypot-ssh",
            "source_process": "ssh",
            "user_context": "unknown",
            "metadata": {"destination_port": 22}
        }
        
        alert = self.handler.process_deception_interaction(event)
        assert alert is not None
        assert alert["alert_type"] == "DECEPTION_INTERACTION"
        assert alert["severity"] == "HIGH"
        assert len(self.handler.interactions) == 1


class TestRBACController:
    """Test role-based access control"""
    
    def setup_method(self):
        """Set up test environment"""
        self.temp_dir = tempfile.mkdtemp()
        self.log_path = Path(self.temp_dir) / "test_audit.db"
        self.attestor = CryptographicEventAttestor()
        self.logger = TamperProofLogger(self.log_path, self.attestor)
        self.rbac = RBACController(self.logger)
    
    def teardown_method(self):
        """Clean up test environment"""
        shutil.rmtree(self.temp_dir)
    
    def test_user_creation(self):
        """Test creating users with different roles"""
        # Create admin user
        self.rbac.create_user(
            username="admin",
            password="Admin123!",
            role=Role.ADMIN,
            email="admin@test.com"
        )
        
        assert "admin" in self.rbac.users
        assert self.rbac.users["admin"].role == Role.ADMIN
        
        # Create analyst user
        self.rbac.create_user(
            username="analyst",
            password="Analyst123!",
            role=Role.ANALYST,
            email="analyst@test.com"
        )
        
        assert "analyst" in self.rbac.users
        assert self.rbac.users["analyst"].role == Role.ANALYST
    
    def test_authentication(self):
        """Test user authentication"""
        # Create user
        self.rbac.create_user(
            username="testuser",
            password="Test123!",
            role=Role.OPERATOR,
            email="test@test.com"
        )
        
        # Test valid authentication
        user = self.rbac.authenticate_user("testuser", "Test123!")
        assert user is not None
        assert user.username == "testuser"
        
        # Test invalid authentication
        user = self.rbac.authenticate_user("testuser", "wrongpassword")
        assert user is None
    
    def test_password_complexity(self):
        """Test password complexity validation"""
        # Valid passwords
        assert self.rbac._validate_password("ValidPass123!") is True
        assert self.rbac._validate_password("AnotherGood1@") is True
        
        # Invalid passwords
        assert self.rbac._validate_password("weak") is False  # Too short
        assert self.rbac._validate_password("nouppercase123!") is False  # No uppercase
        assert self.rbac._validate_password("NOLOWERCASE123!") is False  # No lowercase
        assert self.rbac._validate_password("NoNumbers!") is False  # No numbers
        assert self.rbac._validate_password("NoSpecialChars123") is False  # No special chars


class TestSecureGraphStorage:
    """Test secure graph storage functionality"""
    
    def setup_method(self):
        """Set up test environment"""
        self.temp_dir = tempfile.mkdtemp()
        self.log_path = Path(self.temp_dir) / "test_audit.db"
        self.db_path = Path(self.temp_dir) / "test_graph.db"
        
        self.attestor = CryptographicEventAttestor()
        self.logger = TamperProofLogger(self.log_path, self.attestor)
        
        # Generate encryption key
        key = b"test_key_32_bytes_long_exactly!!" # 32 bytes
        self.storage = SecureGraphStorage(self.db_path, key, self.logger)
    
    def teardown_method(self):
        """Clean up test environment"""
        shutil.rmtree(self.temp_dir)
    
    def test_graph_save_load(self):
        """Test saving and loading encrypted graphs"""
        # Create test graph data
        import networkx as nx
        graph = nx.DiGraph()
        graph.add_node("node1", data={"type": "device"})
        graph.add_node("node2", data={"type": "process"})
        graph.add_edge("node1", "node2", relation="hosts")
        
        # Save graph
        snapshot_id = self.storage.save_graph_snapshot(graph, {"version": "1.0"})
        assert snapshot_id is not None
        
        # Load graph
        loaded_graph = self.storage.load_graph_snapshot(snapshot_id)
        assert loaded_graph is not None
        assert loaded_graph.number_of_nodes() == 2
        assert loaded_graph.number_of_edges() == 1
        assert "node1" in loaded_graph.nodes()
        assert "node2" in loaded_graph.nodes()
    
    def test_encryption_integrity(self):
        """Test data encryption and integrity"""
        test_data = {"sensitive": "information", "number": 12345}
        
        # Encrypt data
        encrypted, nonce = self.storage._encrypt_data(test_data)
        assert encrypted != json.dumps(test_data).encode()
        
        # Decrypt data
        decrypted = self.storage._decrypt_data(encrypted, nonce)
        assert decrypted == test_data


class TestIntegration:
    """Test integration between new and existing components"""
    
    def setup_method(self):
        """Set up integrated test environment"""
        self.temp_dir = tempfile.mkdtemp()
        self.log_path = Path(self.temp_dir) / "test_audit.db"
        
        # Initialize all components
        self.attestor = CryptographicEventAttestor()
        self.logger = TamperProofLogger(self.log_path, self.attestor)
        self.validator = EventValidator(self.logger)
        self.rbac = RBACController(self.logger)
        self.engine = CorrelationEngine(self.logger, self.validator)
        self.deception = DeceptionSignalHandler(self.logger, self.attestor.private_key)
        
        # Storage
        key = b"integration_test_key_32_bytess!!" # 32 bytes
        db_path = Path(self.temp_dir) / "integration_graph.db"
        self.storage = SecureGraphStorage(db_path, key, self.logger)
    
    def teardown_method(self):
        """Clean up test environment"""
        shutil.rmtree(self.temp_dir)
    
    def test_full_event_pipeline(self):
        """Test complete event processing pipeline"""
        # 1. Create and sign an event with attestor
        event_data = {
            "event_id": "pipeline-001",
            "device_id": "endpoint-001",
            "timestamp": time.time(),
            "event_type": "file_access",
            "source_process": "notepad.exe",
            "target_entity": "sensitive.txt",
            "user_context": "admin",
            "network_destination": "",
            "metadata": {"action": "read", "file_size": 1024},
            "previous_event_hash": "",
            "sequence_number": 1
        }
        
        signature, event_hash = self.attestor.sign_event_dict(event_data)
        signed_event = SignedEvent(event=event_data, signature=signature)
        
        # 2. Validate the event
        validation_result = self.validator.validate_event_signature(signed_event, self.attestor.public_key)
        assert validation_result is True
        
        # 3. Add to correlation engine
        correlation_result = self.engine.add_event_to_graph(event_data)
        assert correlation_result is True
        
        # 4. Check statistics
        stats = self.engine.get_statistics()
        assert stats['node_count'] > 0
        assert stats['event_buffer_size'] == 1
        
        # 5. Save graph snapshot
        snapshot_id = self.storage.save_graph_snapshot(self.engine.graph, {"pipeline_test": True})
        assert snapshot_id is not None
        
        # 6. Verify log integrity
        assert self.logger.verify_integrity() is True
    
    def test_security_incident_workflow(self):
        """Test handling a security incident with deception detection"""
        # 1. Set up honeypot
        honeypot = DeceptionAsset(
            asset_id="honeypot-ftp",
            asset_type=DeceptionAssetType.HONEYPOT,
            location="192.168.1.102",
            description="FTP honeypot",
            metadata={"port": 21, "service": "ftp"},
            created_at=time.time()
        )
        self.deception.register_asset(honeypot)
        
        # 2. Create suspicious event targeting honeypot
        malicious_event = {
            "event_id": "incident-001",
            "device_id": "suspicious-endpoint",
            "timestamp": time.time(),
            "event_type": "network_connection",
            "source_process": "ftp_client.exe",
            "target_entity": "honeypot-ftp",
            "user_context": "unknown",
            "network_destination": "192.168.1.100:21",
            "metadata": {"connection_type": "ftp"},
            "previous_event_hash": "",
            "sequence_number": 1
        }
        
        # 3. Process deception interaction
        deception_alert = self.deception.process_deception_interaction(malicious_event)
        assert deception_alert is not None
        assert deception_alert["severity"] == "HIGH"
        
        # 4. Add to correlation engine
        self.engine.add_event_to_graph(malicious_event)
        
        # 5. Update endpoint reputation (simulate discovery of compromise)
        reputation = EndpointReputation()
        reputation.update_score("suspicious-endpoint", -0.8, "honeypot_interaction")
        assert reputation.is_quarantined("suspicious-endpoint") is True
        
        # 6. Verify all components logged the incident
        assert len(self.deception.interactions) == 1
        assert self.logger.verify_integrity() is True


def run_comprehensive_tests():
    """Run all coordinator component tests"""
    print("🧪 Running Comprehensive Coordinator Tests...")
    print("=" * 60)
    
    # Import pytest and run tests
    import subprocess
    import sys
    
    # Run this test file with pytest
    result = subprocess.run([
        sys.executable, "-m", "pytest", 
        __file__, 
        "-v", "--tb=short"
    ], capture_output=True, text=True)
    
    print("STDOUT:")
    print(result.stdout)
    print("\nSTDERR:")
    print(result.stderr)
    print(f"\nReturn code: {result.returncode}")
    
    return result.returncode == 0


if __name__ == "__main__":
    success = run_comprehensive_tests()
    if success:
        print("✅ All coordinator tests passed!")
    else:
        print("❌ Some tests failed!")
    sys.exit(0 if success else 1)