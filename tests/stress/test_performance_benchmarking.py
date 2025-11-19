"""
Performance Benchmarks for Endpoint Agent Components
Tests cryptographic operations, graph operations, and correlation speed.
"""

import pytest
import time
import numpy as np
from pathlib import Path
import tempfile

from crypto.attestor import CryptographicEventAttestor, SecurityEvent
from audit.tamper_proof_logger import TamperProofLogger
from storage.secure_model_storage import SecureModelStorage
from endpoint_agent.coordinator.event_validator import EventValidator
from endpoint_agent.coordinator.correlation_engine import CorrelationEngine


class TestCryptographicPerformance:
    """Benchmark cryptographic operations"""
    
    @pytest.fixture
    def attestor(self):
        return CryptographicEventAttestor()
    
    def test_signing_throughput(self, benchmark, attestor):
        """Benchmark: Ed25519 event signing speed"""
        event = SecurityEvent(
            event_id="bench-001",
            timestamp=time.time(),
            event_type="test",
            source_process="test.exe",
            target_entity="target",
            user_context="user",
            network_destination=None,
            metadata={},
            previous_event_hash="",
            sequence_number=0
        )
        
        # Benchmark signing
        result = benchmark(attestor.sign_event, event)
        
        # Verify performance target (>10,000 ops/sec)
        assert benchmark.stats.stats.mean < 0.0001  # < 100 microseconds
    
    def test_verification_throughput(self, benchmark, attestor):
        """Benchmark: Signature verification speed"""
        event = SecurityEvent(
            event_id="bench-002",
            timestamp=time.time(),
            event_type="test",
            source_process="test.exe",
            target_entity="target",
            user_context="user",
            network_destination=None,
            metadata={},
            previous_event_hash="",
            sequence_number=0
        )
        
        signature, _ = attestor.sign_event(event)
        
        # Benchmark verification
        result = benchmark(
            attestor.verify_event_signature,
            event,
            signature,
            attestor.public_key
        )
        
        assert result is True
    
    def test_hash_computation(self, benchmark):
        """Benchmark: SHA3-512 hashing speed"""
        import hashlib
        
        data = b"test data" * 1000  # 9KB
        
        result = benchmark(hashlib.sha3_512, data)
        
        assert result is not None


class TestStoragePerformance:
    """Benchmark secure storage operations"""
    
    @pytest.fixture
    def storage(self):
        temp_dir = tempfile.mkdtemp()
        attestor = CryptographicEventAttestor()
        logger = TamperProofLogger(
            Path(temp_dir) / "audit.db",
            attestor
        )
        return SecureModelStorage(
            Path(temp_dir) / "models",
            "bench-device",
            logger
        )
    
    def test_model_encryption_speed(self, benchmark, storage):
        """Benchmark: Model encryption with AES-256-GCM"""
        model_weights = {
            'layer1': np.random.rand(100, 100),
            'layer2': np.random.rand(100, 50)
        }
        metadata = {'epoch': 1}
        
        # Benchmark save (includes encryption)
        version = benchmark(storage.save_model, model_weights, metadata)
        
        assert version == 1
    
    def test_model_decryption_speed(self, benchmark, storage):
        """Benchmark: Model decryption speed"""
        # Save a model first
        model_weights = {
            'layer': np.random.rand(50, 50)
        }
        version = storage.save_model(model_weights, {})
        
        # Benchmark load (includes decryption)
        loaded = benchmark(storage.load_model, version)
        
        assert loaded is not None


class TestCorrelationPerformance:
    """Benchmark correlation engine operations"""
    
    @pytest.fixture
    def correlation_engine(self):
        temp_dir = tempfile.mkdtemp()
        attestor = CryptographicEventAttestor()
        logger = TamperProofLogger(
            Path(temp_dir) / "audit.db",
            attestor
        )
        validator = EventValidator(logger)
        return CorrelationEngine(logger, validator, max_nodes=10000)
    
    def test_event_addition_speed(self, benchmark, correlation_engine):
        """Benchmark: Adding events to correlation graph"""
        event = {
            'event_id': 'bench-001',
            'device_id': 'bench-device',
            'timestamp': time.time(),
            'event_type': 'test',
            'source_process': 'test.exe',
            'target_entity': 'target',
            'user_context': 'user',
            'network_destination': '192.168.1.1:443',
            'metadata': {},
            'previous_event_hash': '',
            'sequence_number': 0
        }
        
        # Benchmark graph addition
        success = benchmark(correlation_engine.add_event_to_graph, event)
        
        assert success is True
    
    def test_correlation_speed(self, benchmark, correlation_engine):
        """Benchmark: Event correlation computation"""
        # Add 100 events first
        for i in range(100):
            event = {
                'event_id': f'bench-{i}',
                'device_id': f'device-{i % 10}',
                'timestamp': time.time(),
                'event_type': 'test',
                'source_process': 'test.exe',
                'target_entity': 'target',
                'user_context': f'user-{i % 5}',
                'network_destination': f'192.168.1.{i}:443',
                'metadata': {},
                'previous_event_hash': '',
                'sequence_number': i
            }
            correlation_engine.add_event_to_graph(event)
        
        # Benchmark correlation
        anomalies = benchmark(correlation_engine.correlate_events, 300)
        
        assert isinstance(anomalies, list)


class TestLoggerPerformance:
    """Benchmark logging operations"""
    
    @pytest.fixture
    def logger(self):
        temp_dir = tempfile.mkdtemp()
        attestor = CryptographicEventAttestor()
        return TamperProofLogger(
            Path(temp_dir) / "audit.db",
            attestor
        )
    
    def test_log_write_speed(self, benchmark, logger):
        """Benchmark: Tamper-proof log write speed"""
        # Benchmark logging
        benchmark(
            logger.log,
            "INFO",
            "Benchmark",
            "Test message",
            {"key": "value"}
        )
    
    def test_log_integrity_check_speed(self, benchmark, logger):
        """Benchmark: Log integrity verification speed"""
        # Write 100 logs first
        for i in range(100):
            logger.log("INFO", "Test", f"Message {i}")
        
        # Benchmark verification
        result = benchmark(logger.verify_log_integrity)
        
        assert result is True


# Comparison groups for different algorithms
@pytest.mark.parametrize("size", [100, 1000, 10000])
def test_graph_scaling(benchmark, size):
    """Test how graph operations scale with size"""
    temp_dir = tempfile.mkdtemp()
    attestor = CryptographicEventAttestor()
    logger = TamperProofLogger(Path(temp_dir) / "audit.db", attestor)
    validator = EventValidator(logger)
    engine = CorrelationEngine(logger, validator, max_nodes=size * 2)
    
    # Add events
    for i in range(size):
        event = {
            'event_id': f'scale-{i}',
            'device_id': f'device-{i % 10}',
            'timestamp': time.time(),
            'event_type': 'test',
            'source_process': 'test.exe',
            'target_entity': 'target',
            'user_context': f'user-{i % 5}',
            'network_destination': None,
            'metadata': {},
            'previous_event_hash': '',
            'sequence_number': i
        }
        engine.add_event_to_graph(event)
    
    # Benchmark query on full graph
    results = benchmark(
        engine.query_graph,
        'neighbors',
        {'node_id': 'device-0'},
        limit=100
    )
    
    print(f"\nGraph size: {size} nodes, Query time: {benchmark.stats.stats.mean*1000:.2f}ms")
