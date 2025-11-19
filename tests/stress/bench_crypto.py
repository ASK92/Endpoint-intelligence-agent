"""
Simple Performance Benchmarks for Endpoint Agent
Tests core component performance without complex dependencies.
"""

import pytest
import time
import sys
from pathlib import Path

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent.parent / "src"))

from crypto.attestor import CryptographicEventAttestor, SecurityEvent


class TestCryptographicPerformance:
    """Benchmark cryptographic operations"""
    
    @pytest.fixture
    def attestor(self):
        return CryptographicEventAttestor()
    
    def test_signing_speed(self, benchmark, attestor):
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
        
        # Benchmark signing operation
        result = benchmark(attestor.sign_event, event)
        
        # Extract timing statistics
        print(f"\n🔥 SIGNING PERFORMANCE:")
        print(f"   Mean time: {benchmark.stats.stats.mean:.6f} seconds")
        print(f"   Min time:  {benchmark.stats.stats.min:.6f} seconds")
        print(f"   Max time:  {benchmark.stats.stats.max:.6f} seconds")
        print(f"   Operations/sec: {1/benchmark.stats.stats.mean:.0f}")
        
        # Performance assertion (should be very fast)
        assert benchmark.stats.stats.mean < 0.001  # < 1ms per signature
    
    def test_verification_speed(self, benchmark, attestor):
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
            sequence_number=1
        )
        
        # Pre-sign event for verification test
        signature, event_hash = attestor.sign_event(event)
        
        # Benchmark verification operation
        result = benchmark(attestor.verify_event_signature, event, signature, attestor.public_key)
        
        print(f"\n🔍 VERIFICATION PERFORMANCE:")
        print(f"   Mean time: {benchmark.stats.stats.mean:.6f} seconds")
        print(f"   Min time:  {benchmark.stats.stats.min:.6f} seconds")
        print(f"   Max time:  {benchmark.stats.stats.max:.6f} seconds")
        print(f"   Operations/sec: {1/benchmark.stats.stats.mean:.0f}")
        
        # Verification should be fast
        assert benchmark.stats.stats.mean < 0.001  # < 1ms per verification
        assert result is True
    
    def test_key_generation_speed(self, benchmark):
        """Benchmark: Ed25519 key generation speed"""
        
        # Benchmark key generation
        result = benchmark(CryptographicEventAttestor)
        
        print(f"\n🔑 KEY GENERATION PERFORMANCE:")
        print(f"   Mean time: {benchmark.stats.stats.mean:.6f} seconds")
        print(f"   Min time:  {benchmark.stats.stats.min:.6f} seconds")
        print(f"   Max time:  {benchmark.stats.stats.max:.6f} seconds")
        print(f"   Keys/sec: {1/benchmark.stats.stats.mean:.0f}")
        
        # Key generation should be reasonable
        assert benchmark.stats.stats.mean < 0.01  # < 10ms per key generation
        assert result is not None
    
    def test_bulk_operations(self, attestor):
        """Test bulk cryptographic operations for throughput measurement"""
        num_operations = 1000
        events = []
        
        # Generate test events
        for i in range(num_operations):
            event = SecurityEvent(
                event_id=f"bulk-{i}",
                timestamp=time.time(),
                event_type="bulk_test",
                source_process="bulk.exe",
                target_entity=f"target-{i}",
                user_context="bulk_user",
                network_destination=None,
                metadata={"batch": i},
                previous_event_hash="",
                sequence_number=i
            )
            events.append(event)
        
        # Measure bulk signing
        start_time = time.time()
        signatures = []
        for event in events:
            signature, _ = attestor.sign_event(event)
            signatures.append(signature)
        signing_time = time.time() - start_time
        
        # Measure bulk verification
        start_time = time.time()
        for i, event in enumerate(events):
            result = attestor.verify_event_signature(event, signatures[i], attestor.public_key)
            assert result is True
        verification_time = time.time() - start_time
        
        # Performance metrics
        signing_throughput = num_operations / signing_time
        verification_throughput = num_operations / verification_time
        
        print(f"\n BULK OPERATIONS PERFORMANCE:")
        print(f"   Events processed: {num_operations}")
        print(f"   Signing throughput: {signing_throughput:.0f} ops/sec")
        print(f"   Verification throughput: {verification_throughput:.0f} ops/sec")
        print(f"   Total signing time: {signing_time:.3f} seconds")
        print(f"   Total verification time: {verification_time:.3f} seconds")
        
        # Performance requirements
        assert signing_throughput > 1000  # > 1K signatures/sec
        assert verification_throughput > 1000  # > 1K verifications/sec


if __name__ == "__main__":
    # Run benchmarks directly
    pytest.main([__file__, "-v", "--benchmark-only"])