"""
Debug concurrent submission test - SMALLER SCALE
Test only 50 events to understand the quarantine behavior
"""

import tempfile
import time
import concurrent.futures
from pathlib import Path
from crypto.attestor import CryptographicEventAttestor
from audit.tamper_proof_logger import TamperProofLogger
from endpoint_agent.coordinator.event_validator import EventValidator
from endpoint_agent.coordinator.correlation_engine import CorrelationEngine


def debug_concurrent_test():
    """Test 50 concurrent events to debug quarantine issue"""
    temp_dir = tempfile.mkdtemp()
    attestor = CryptographicEventAttestor()
    logger = TamperProofLogger(Path(temp_dir) / "debug.db", attestor)
    validator = EventValidator(logger)
    engine = CorrelationEngine(logger, validator, max_nodes=1000)
    
    # Register endpoint
    validator.register_endpoint("debug-device", attestor.export_public_key())
    
    print(f"Initial reputation: {validator.reputation.get_score('debug-device')}")
    
    def submit_event(i):
        """Submit single event"""
        import json
        import hashlib
        import base64
        
        event_data = {
            'event_id': f'debug-{i}',
            'device_id': 'debug-device',
            'timestamp': time.time(),
            'event_type': 'test',
            'source_process': 'test.exe',
            'target_entity': 'target',
            'user_context': 'user',
            'network_destination': None,
            'metadata': {},
            'previous_event_hash': '',
            'sequence_number': i
        }
        
        # Sign
        event_json = json.dumps(event_data, sort_keys=True).encode('utf-8')
        event_hash = hashlib.sha3_512(event_json).hexdigest()
        signature = attestor.private_key.sign(event_hash.encode('utf-8'))
        
        from endpoint_agent.coordinator.event_validator import SignedEvent
        signed_event = SignedEvent(
            event=event_data,
            signature=base64.b64encode(signature).decode('utf-8')
        )
        
        # Validate
        is_valid, validated, error = validator.validate_event(signed_event)
        
        if not is_valid:
            print(f"Event {i} failed validation: {error}")
            print(f"  Reputation after failure: {validator.reputation.get_score('debug-device')}")
            return False
        
        # Add to graph
        try:
            event_dict = validated.model_dump()
        except AttributeError:
            event_dict = validated.dict()
        
        success = engine.add_event_to_graph(event_dict)
        return success
    
    # Test with lower concurrency first
    print("Testing 50 events with 10 workers...")
    start_time = time.time()
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(submit_event, i) for i in range(50)]
        results = [f.result() for f in concurrent.futures.as_completed(futures)]
    
    elapsed = time.time() - start_time
    success_count = sum(1 for r in results if r)
    
    print(f"Results: {success_count}/50 events in {elapsed:.2f}s")
    print(f"Final reputation: {validator.reputation.get_score('debug-device')}")
    print(f"Quarantined: {validator.reputation.is_quarantined('debug-device')}")
    
    return success_count, elapsed


if __name__ == "__main__":
    import sys
    import os
    
    # Add src to path
    src_path = os.path.abspath("src")
    if src_path not in sys.path:
        sys.path.insert(0, src_path)
    
    debug_concurrent_test()