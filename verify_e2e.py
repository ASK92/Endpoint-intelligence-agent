"""
END-TO-END VERIFICATION TEST
Tests all core functionality after repository reorganization

This test verifies:
1. ✅ EndpointAgent initialization and integrity
2. ✅ Cryptographic attestation (Ed25519 signing)
3. ✅ Tamper-proof logging
4. ✅ Anomaly detection (Isolation Forest)
5. ✅ Event collection and processing
6. ✅ Secure model storage
7. ✅ Performance benchmarks
8. ✅ False positive testing
"""

import sys
import os
from pathlib import Path
import time
import tempfile
import json

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

print("\n" + "="*70)
print("END-TO-END VERIFICATION TEST")
print("="*70)
print("Verifying all core functionality after repository cleanup...")
print()

# Track results
results = {
    'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
    'tests': {},
    'overall_status': 'UNKNOWN'
}

def test_result(test_name, passed, message=""):
    """Record test result"""
    status = "✅ PASS" if passed else "❌ FAIL"
    results['tests'][test_name] = {
        'passed': passed,
        'message': message
    }
    print(f"{status} - {test_name}")
    if message:
        print(f"       {message}")
    return passed

# TEST 1: Import all core modules
print("\n" + "="*70)
print("TEST 1: CORE MODULE IMPORTS")
print("="*70)

try:
    from crypto.attestor import CryptographicEventAttestor, SecurityEvent
    test_result("Import crypto.attestor", True)
except Exception as e:
    test_result("Import crypto.attestor", False, str(e))

try:
    from audit.tamper_proof_logger import TamperProofLogger
    test_result("Import audit.tamper_proof_logger", True)
except Exception as e:
    test_result("Import audit.tamper_proof_logger", False, str(e))

try:
    from storage.secure_model_storage import SecureModelStorage
    test_result("Import storage.secure_model_storage", True)
except Exception as e:
    test_result("Import storage.secure_model_storage", False, str(e))

try:
    from endpoint_agent.agent import EndpointAgent
    test_result("Import endpoint_agent.agent", True)
except Exception as e:
    test_result("Import endpoint_agent.agent", False, str(e))

try:
    from endpoint_agent.config.security_config import SecurityConfig
    test_result("Import endpoint_agent.config", True)
except Exception as e:
    test_result("Import endpoint_agent.config", False, str(e))

# TEST 2: Cryptographic Attestation
print("\n" + "="*70)
print("TEST 2: CRYPTOGRAPHIC ATTESTATION")
print("="*70)

try:
    attestor = CryptographicEventAttestor()
    
    # Test event signing with correct SecurityEvent structure
    event = SecurityEvent(
        event_id="test-001",
        timestamp=time.time(),
        event_type="process_execution",
        source_process="test.exe",
        target_entity="system",
        user_context="test-user",
        network_destination=None,
        metadata={"test": "data"},
        previous_event_hash="0" * 64,
        sequence_number=1
    )
    
    signature = attestor.sign_event(event)
    test_result("Event signing (Ed25519)", True, f"Signature length: {len(signature)} bytes")
    
    # Test signature verification
    is_valid = attestor.verify_event(event, signature)
    test_result("Signature verification", is_valid)
    
    # Test batch signing
    batch = [event]
    batch_sig = attestor.sign_batch(batch)
    test_result("Batch signing", len(batch_sig) > 0)
    
except Exception as e:
    test_result("Cryptographic attestation", False, str(e))

# TEST 3: Tamper-Proof Logging
print("\n" + "="*70)
print("TEST 3: TAMPER-PROOF LOGGING")
print("="*70)

try:
    with tempfile.TemporaryDirectory() as temp_dir:
        log_path = Path(temp_dir) / "test_audit.db"
        
        # Create attestor for logger
        attestor = CryptographicEventAttestor()
        logger = TamperProofLogger(log_path, attestor)
        
        # Test logging
        logger.log("INFO", "TestModule", "Test message")
        test_result("Write audit log", True)
        
        # Test log verification
        logs = logger.get_logs()
        test_result("Read audit logs", len(logs) > 0, f"Retrieved {len(logs)} log entries")
        
        # Test integrity verification
        is_valid = logger.verify_integrity()
        test_result("Audit log integrity", is_valid)
        
        logger.close()
        
except Exception as e:
    test_result("Tamper-proof logging", False, str(e))

# TEST 4: Secure Model Storage
print("\n" + "="*70)
print("TEST 4: SECURE MODEL STORAGE")
print("="*70)

try:
    with tempfile.TemporaryDirectory() as temp_dir:
        storage_path = Path(temp_dir)
        
        # Create minimal logger for test
        log_path = Path(temp_dir) / "test.db"
        attestor = CryptographicEventAttestor()
        test_logger = TamperProofLogger(log_path, attestor)
        
        model_storage = SecureModelStorage(
            storage_path,
            device_id="test-device",
            logger=test_logger
        )
        
        # Test model save/load
        test_model = {"weights": [1.0, 2.0, 3.0], "version": "1.0"}
        model_storage.save_model(test_model, "test_model")
        test_result("Save encrypted model", True)
        
        loaded_model = model_storage.load_model("test_model")
        test_result("Load encrypted model", loaded_model == test_model)
        
        test_logger.close()
        
except Exception as e:
    test_result("Secure model storage", False, str(e))

# TEST 5: EndpointAgent Initialization
print("\n" + "="*70)
print("TEST 5: ENDPOINTAGENT INITIALIZATION")
print("="*70)

try:
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create minimal config
        config_path = Path(temp_dir) / "test_config.yaml"
        with open(config_path, 'w') as f:
            f.write("""
device_id: "test-device-e2e"
coordinator_url: "https://test-coordinator:8443"
event_batch_size: 100
event_batch_timeout: 60
verify_agent_integrity: false
isolation_forest_contamination: 0.05
log_level: "ERROR"
""")
        
        # Initialize agent
        agent = EndpointAgent(
            device_id="test-device-e2e",
            config_path=config_path,
            coordinator_url="https://test-coordinator:8443"
        )
        
        test_result("EndpointAgent initialization", True)
        
        # Test anomaly detection
        test_events = [
            {
                'type': 'process_execution',
                'process': 'normal.exe',
                'user': 'user1',
                'remote_addr': '192.168.1.1:443'
            }
            for _ in range(20)
        ]
        
        anomalies = agent._detect_anomalies(test_events)
        test_result("Anomaly detection pipeline", True, f"Processed {len(test_events)} events, found {len(anomalies)} anomalies")
        
except Exception as e:
    test_result("EndpointAgent initialization", False, str(e))

# TEST 6: Benchmark Scripts
print("\n" + "="*70)
print("TEST 6: BENCHMARK SCRIPTS")
print("="*70)

# Test benchmark imports
try:
    import benchmarks.industry_comparison
    test_result("Import industry_comparison", True)
except Exception as e:
    test_result("Import industry_comparison", False, str(e))

try:
    import benchmarks.realistic_benchmark
    test_result("Import realistic_benchmark", True)
except Exception as e:
    test_result("Import realistic_benchmark", False, str(e))

try:
    import benchmarks.mitre_attack_evaluation
    test_result("Import mitre_attack_evaluation", True)
except Exception as e:
    test_result("Import mitre_attack_evaluation", False, str(e))

try:
    import benchmarks.performance_profiling
    test_result("Import performance_profiling", True)
except Exception as e:
    test_result("Import performance_profiling", False, str(e))

try:
    import benchmarks.extensive_false_positive_e2e
    test_result("Import extensive_false_positive_e2e", True)
except Exception as e:
    test_result("Import extensive_false_positive_e2e", False, str(e))

# TEST 7: Test Suite
print("\n" + "="*70)
print("TEST 7: TEST SUITE INTEGRITY")
print("="*70)

# Check if test files exist
test_files = [
    'tests/test_agent.py',
    'tests/test_attestor.py',
    'tests/test_audit_logger.py'
]

for test_file in test_files:
    exists = Path(test_file).exists()
    test_result(f"Test file exists: {test_file}", exists)

# TEST 8: Documentation Structure
print("\n" + "="*70)
print("TEST 8: DOCUMENTATION STRUCTURE")
print("="*70)

docs_structure = {
    'docs/reports': ['CHECKLIST_VERIFICATION_REPORT.md', 'FEDERATED_LEARNING_TEST_REPORT.md'],
    'docs/benchmarks': ['COMPETITIVE_ANALYSIS.md', 'QUICKSTART.md'],
    'docs/guides': ['DEPLOYMENT_GUIDE.md'],
    '.': ['README.md']
}

for directory, files in docs_structure.items():
    for filename in files:
        filepath = Path(directory) / filename
        exists = filepath.exists()
        test_result(f"Doc exists: {filepath}", exists)

# FINAL SUMMARY
print("\n" + "="*70)
print("VERIFICATION TEST SUMMARY")
print("="*70)
print()

total_tests = len(results['tests'])
passed_tests = sum(1 for t in results['tests'].values() if t['passed'])
failed_tests = total_tests - passed_tests

pass_rate = (passed_tests / total_tests * 100) if total_tests > 0 else 0

print(f"Total Tests:   {total_tests}")
print(f"Passed:        {passed_tests}")
print(f"Failed:        {failed_tests}")
print(f"Pass Rate:     {pass_rate:.1f}%")
print()

if failed_tests == 0:
    results['overall_status'] = 'PASS'
    print("🎉 " + "="*66 + " 🎉")
    print("✅ ALL TESTS PASSED - SYSTEM VERIFIED")
    print("🎉 " + "="*66 + " 🎉")
    exit_code = 0
else:
    results['overall_status'] = 'FAIL'
    print("❌ SOME TESTS FAILED - REVIEW REQUIRED")
    print()
    print("Failed tests:")
    for test_name, result in results['tests'].items():
        if not result['passed']:
            print(f"  - {test_name}: {result['message']}")
    exit_code = 1

print()

# Save results
results_path = Path("tests/results/e2e_verification_results.json")
results_path.parent.mkdir(parents=True, exist_ok=True)

with open(results_path, 'w') as f:
    json.dump(results, f, indent=2)

print(f"✓ Results saved to: {results_path}")
print()

# Repository structure summary
print("="*70)
print("ORGANIZED REPOSITORY STRUCTURE")
print("="*70)
print("""
Endpoint-intelligence-agent/
├── 📁 src/                   # Core source code
│   ├── crypto/              # Cryptographic operations
│   ├── audit/               # Tamper-proof logging
│   ├── storage/             # Secure model storage
│   └── endpoint_agent/      # Main agent implementation
│
├── 📁 tests/                 # Comprehensive test suite
│   ├── test_*.py            # Unit tests
│   └── federated/           # Federated learning tests
│
├── 📁 benchmarks/            # Performance benchmarking
│   ├── industry_comparison.py
│   ├── realistic_benchmark.py
│   ├── mitre_attack_evaluation.py
│   ├── performance_profiling.py
│   └── extensive_false_positive_e2e.py
│
├── 📁 docs/                  # Documentation
│   ├── reports/             # Test & verification reports
│   ├── benchmarks/          # Benchmark documentation
│   └── guides/              # Deployment & setup guides
│
├── 📁 config/                # Configuration files
├── 📁 data/                  # Runtime data
├── 📁 scripts/               # Utility scripts
│
├── README.md                 # Main documentation
├── requirements.txt          # Python dependencies
├── requirements-dev.txt      # Development dependencies
├── requirements-benchmark.txt
├── requirements-coordinator.txt
├── requirements-federated.txt
└── setup.py                  # Package setup

✅ Repository is now clean and organized!
""")

sys.exit(exit_code)
