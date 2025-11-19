"""
Concurrent Stress Test for Endpoint Agent
Tests system under concurrent load scenarios.
"""

import time
import threading
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
import random

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent.parent / "src"))

from crypto.attestor import CryptographicEventAttestor, SecurityEvent


class TestConcurrentStress:
    """Test concurrent operations and system stress"""
    
    def test_concurrent_signing(self):
        """Test concurrent event signing from multiple threads"""
        num_threads = 10
        events_per_thread = 100
        total_events = num_threads * events_per_thread
        
        attestor = CryptographicEventAttestor()
        results = []
        errors = []
        
        def worker_thread(thread_id, num_events):
            """Worker function for concurrent signing"""
            thread_results = []
            try:
                for i in range(num_events):
                    event = SecurityEvent(
                        event_id=f"thread-{thread_id}-event-{i}",
                        timestamp=time.time(),
                        event_type="concurrent_test",
                        source_process=f"worker-{thread_id}.exe",
                        target_entity=f"target-{i}",
                        user_context=f"user-{thread_id}",
                        network_destination=None,
                        metadata={"thread": thread_id, "event_num": i},
                        previous_event_hash="",
                        sequence_number=i
                    )
                    signature, event_hash = attestor.sign_event(event)
                    thread_results.append((event, signature, event_hash))
                    
                    # Small random delay to simulate real workload
                    time.sleep(random.uniform(0.0001, 0.001))
                    
            except Exception as e:
                errors.append(f"Thread {thread_id}: {str(e)}")
            
            return thread_results
        
        # Start timing
        start_time = time.time()
        
        # Execute concurrent signing
        with ThreadPoolExecutor(max_workers=num_threads) as executor:
            futures = []
            for thread_id in range(num_threads):
                future = executor.submit(worker_thread, thread_id, events_per_thread)
                futures.append(future)
            
            # Collect results
            for future in as_completed(futures):
                try:
                    thread_results = future.result()
                    results.extend(thread_results)
                except Exception as e:
                    errors.append(f"Future error: {str(e)}")
        
        end_time = time.time()
        
        # Calculate performance metrics
        total_time = end_time - start_time
        throughput = len(results) / total_time
        
        print(f"\n🚀 CONCURRENT SIGNING STRESS TEST:")
        print(f"   Threads: {num_threads}")
        print(f"   Events per thread: {events_per_thread}")
        print(f"   Total events: {total_events}")
        print(f"   Successful events: {len(results)}")
        print(f"   Failed events: {len(errors)}")
        print(f"   Total time: {total_time:.3f} seconds")
        print(f"   Throughput: {throughput:.0f} events/sec")
        print(f"   Success rate: {(len(results)/total_events)*100:.1f}%")
        
        if errors:
            print(f"   Errors encountered: {len(errors)}")
            for error in errors[:5]:  # Show first 5 errors
                print(f"     - {error}")
        
        # Performance assertions
        assert len(results) == total_events, f"Expected {total_events} events, got {len(results)}"
        assert len(errors) == 0, f"Encountered {len(errors)} errors during concurrent execution"
        assert throughput > 500, f"Throughput {throughput:.0f} events/sec is too low"
    
    def test_memory_stress(self):
        """Test memory usage under heavy load"""
        import psutil
        import os
        
        # Get initial memory usage
        process = psutil.Process(os.getpid())
        initial_memory = process.memory_info().rss / 1024 / 1024  # MB
        
        attestor = CryptographicEventAttestor()
        events = []
        signatures = []
        
        # Generate and sign a large number of events
        num_events = 5000
        start_time = time.time()
        
        print(f"\n💾 MEMORY STRESS TEST:")
        print(f"   Initial memory: {initial_memory:.1f} MB")
        print(f"   Generating {num_events} events...")
        
        for i in range(num_events):
            event = SecurityEvent(
                event_id=f"memory-test-{i}",
                timestamp=time.time(),
                event_type="memory_stress",
                source_process="memory_test.exe",
                target_entity=f"target-{i}",
                user_context="memory_user",
                network_destination=None,
                metadata={"batch": i // 1000, "data": "x" * 100},  # Some extra data
                previous_event_hash="",
                sequence_number=i
            )
            
            signature, event_hash = attestor.sign_event(event)
            events.append(event)
            signatures.append(signature)
            
            # Check memory every 1000 events
            if i % 1000 == 0 and i > 0:
                current_memory = process.memory_info().rss / 1024 / 1024
                print(f"   Events: {i:4d}, Memory: {current_memory:.1f} MB (+{current_memory-initial_memory:.1f} MB)")
        
        end_time = time.time()
        final_memory = process.memory_info().rss / 1024 / 1024
        
        # Performance metrics
        total_time = end_time - start_time
        throughput = num_events / total_time
        memory_increase = final_memory - initial_memory
        memory_per_event = memory_increase / num_events * 1024  # KB per event
        
        print(f"   Final memory: {final_memory:.1f} MB")
        print(f"   Memory increase: {memory_increase:.1f} MB")
        print(f"   Memory per event: {memory_per_event:.3f} KB")
        print(f"   Processing time: {total_time:.3f} seconds")
        print(f"   Throughput: {throughput:.0f} events/sec")
        
        # Memory efficiency assertions
        assert memory_per_event < 10, f"Memory usage per event {memory_per_event:.3f} KB is too high"
        assert memory_increase < 500, f"Total memory increase {memory_increase:.1f} MB is excessive"
        assert len(events) == num_events, "Not all events were processed"
        assert len(signatures) == num_events, "Not all signatures were generated"
    
    def test_rapid_key_generation(self):
        """Test rapid cryptographic key generation stress"""
        num_keys = 50
        start_time = time.time()
        
        print(f"\n🔑 RAPID KEY GENERATION STRESS TEST:")
        print(f"   Generating {num_keys} key pairs...")
        
        attestors = []
        for i in range(num_keys):
            attestor = CryptographicEventAttestor()
            attestors.append(attestor)
            
            if i % 10 == 0 and i > 0:
                elapsed = time.time() - start_time
                rate = i / elapsed
                print(f"   Keys: {i:2d}, Rate: {rate:.1f} keys/sec")
        
        end_time = time.time()
        total_time = end_time - start_time
        key_generation_rate = num_keys / total_time
        
        print(f"   Total time: {total_time:.3f} seconds")
        print(f"   Key generation rate: {key_generation_rate:.1f} keys/sec")
        print(f"   Average time per key: {total_time/num_keys*1000:.1f} ms")
        
        # Verify all keys are unique and functional
        unique_public_keys = set()
        for attestor in attestors:
            # Test each key by signing something
            test_event = SecurityEvent(
                event_id="key-test",
                timestamp=time.time(),
                event_type="key_verification",
                source_process="test.exe",
                target_entity="test",
                user_context="test",
                network_destination=None,
                metadata={},
                previous_event_hash="",
                sequence_number=0
            )
            signature, _ = attestor.sign_event(test_event)
            assert signature is not None, "Key failed to sign test event"
            
            # Check uniqueness - convert to bytes for hashing
            from cryptography.hazmat.primitives import serialization
            public_key_bytes = attestor.public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw
            )
            assert public_key_bytes not in unique_public_keys, "Duplicate key generated"
            unique_public_keys.add(public_key_bytes)
        
        print(f"   All {num_keys} keys are unique and functional ✓")
        
        # Performance assertions
        assert key_generation_rate > 10, f"Key generation rate {key_generation_rate:.1f} keys/sec is too slow"
        assert len(unique_public_keys) == num_keys, "Not all keys are unique"


if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v", "-s"])