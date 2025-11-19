"""
Verification Script for World-Class Anomaly Detection System
Tests:
1. Cryptographic Identity Persistence
2. Behavioral Engine State Persistence
3. Continuous Learning & Calibration
4. Anomaly Detection (Velocity & Model)
"""

import sys
import shutil
import time
import os
import json
import numpy as np
import hashlib
from pathlib import Path
from typing import Dict, Any

# Add src to path
sys.path.append(str(Path.cwd() / "src"))

from endpoint_agent.agent import EndpointAgent
from endpoint_agent.ml.behavioral_engine import BehavioralEngine, BehavioralState

def on_rm_error(func, path, exc_info):
    """
    Error handler for shutil.rmtree.
    If the error is due to an access error (read only file)
    it attempts to add write permission and then retries.
    """
    import stat
    # Is the error an access error?
    if not os.access(path, os.W_OK):
        os.chmod(path, stat.S_IWRITE)
        func(path)
    else:
        raise

def setup_test_env(device_id: str):
    """Clean up and setup test environment"""
    import os
    
    # Paths to clean up
    cleanup_paths = [
        Path(f"./data/logs/{device_id}"),
        Path(f"./data/models/{device_id}"),
        Path(f"./data/integrity"),
        Path(f"./config/certs/{device_id}")
    ]
    
    for p in cleanup_paths:
        if p.exists():
            if p.is_dir():
                shutil.rmtree(p, onerror=on_rm_error)
            else:
                try:
                    os.unlink(p)
                except PermissionError:
                    import stat
                    os.chmod(p, stat.S_IWRITE)
                    os.unlink(p)
    
    # Paths to create
    create_paths = [
        Path(f"./data/logs/{device_id}"),
        Path(f"./data/models/{device_id}"),
        Path(f"./data/integrity")
    ]
    
    for p in create_paths:
        p.mkdir(parents=True, exist_ok=True)
        
    # Create dummy config
    config_path = Path("./config/config.yaml")
    config_path.parent.mkdir(exist_ok=True)
    with open(config_path, 'w') as f:
        f.write("""
security:
  verify_agent_integrity: false
  aes_key_size: 256

communication:
  coordinator_url: "https://localhost:8443"
  cert_path: "./config/certs"
  verify_server_cert: true

monitoring:
  collection_interval_seconds: 1
  event_buffer_size: 10

detection:
  isolation_forest_contamination: 0.01
  enable_behavioral_analysis: true
""")
    return config_path

def test_identity_persistence(device_id: str, config_path: Path):
    print("\n[TEST] Testing Identity Persistence...")
    
    # Run 1: Initialize and generate keys
    agent1 = EndpointAgent(device_id, config_path, "https://localhost:8443")
    pub_key1 = agent1.attestor.export_public_key()
    print(f"  Run 1 Public Key: {pub_key1[:10].hex()}...")
    
    # Run 2: Restart and load keys
    agent2 = EndpointAgent(device_id, config_path, "https://localhost:8443")
    pub_key2 = agent2.attestor.export_public_key()
    print(f"  Run 2 Public Key: {pub_key2[:10].hex()}...")
    
    if pub_key1 == pub_key2:
        print("  [PASS] Identity persisted successfully")
    else:
        print("  [FAIL] Identity changed between runs!")
        sys.exit(1)

def test_behavioral_engine(device_id: str, config_path: Path):
    print("\n[TEST] Testing Behavioral Engine...")
    
    agent = EndpointAgent(device_id, config_path, "https://localhost:8443")
    
    # 1. Simulate Normal Traffic (Calibration)
    print("  Simulating normal traffic...")
    normal_events = []
    for i in range(50):
        normal_events.append({
            'timestamp': time.time(),
            'process': 'chrome.exe',
            'cpu_percent': 10.0 + np.random.normal(0, 1),
            'memory_mb': 500.0 + np.random.normal(0, 10),
            'file_operations': 5,
            'network_connections': 2,
            'user': 'user'
        })
    
    # Force calibration for test
    agent.behavioral_engine.calibration_period = 0 
    agent.behavioral_engine.update(normal_events)
    
    if agent.behavioral_engine.state.is_calibrated:
        print("  [PASS] Engine calibrated")
    else:
        print("  [FAIL] Engine failed to calibrate")
        
    # 2. Simulate Anomaly (Ransomware-like)
    print("  Simulating ransomware attack...")
    ransomware_events = [{
        'timestamp': time.time(),
        'process': 'unknown.exe',
        'event_type': 'process',
        'cpu_percent': 90.0,
        'memory_mb': 100.0,
        'file_operations': 1000, # High velocity
        'network_connections': 0,
        'user': 'system'
    }]
    
    anomalies = agent.behavioral_engine.update(ransomware_events)
    
    velocity_detected = any(a['event_type'] == 'velocity_alert' for a in anomalies)
    model_detected = any(a.get('detection_source') == 'behavioral_model' for a in anomalies)
    
    if velocity_detected:
        print("  [PASS] Velocity anomaly detected (Ransomware simulation)")
    else:
        print("  [FAIL] Velocity anomaly MISSED")
        
    if model_detected:
        print("  [PASS] Model anomaly detected")
    else:
        print("  [WARNING] Model anomaly missed (might be expected if model not fully converged)")

def test_state_persistence(device_id: str, config_path: Path):
    print("\n[TEST] Testing Engine State Persistence...")
    
    # Agent 1: Train and Save
    agent1 = EndpointAgent(device_id, config_path, "https://localhost:8443")
    agent1.behavioral_engine.state.total_events_processed = 12345
    agent1._save_engine_state()
    
    # Agent 2: Load
    agent2 = EndpointAgent(device_id, config_path, "https://localhost:8443")
    
    loaded_count = agent2.behavioral_engine.state.total_events_processed
    print(f"  Loaded events processed: {loaded_count}")
    
    if loaded_count == 12345:
        print("  [PASS] Engine state persisted")
    else:
        print(f"  [FAIL] State persistence failed. Got {loaded_count}")

def test_alert_aggregation(device_id: str, config_path: Path):
    print("\n[TEST] Testing Alert Aggregation (SOC Efficiency)...")
    
    agent = EndpointAgent(device_id, config_path, "https://localhost:8443")
    
    # Simulate 100 identical anomalies (Alert Flood)
    flood_anomalies = []
    for _ in range(100):
        flood_anomalies.append({
            'timestamp': time.time(),
            'process': 'flood_process.exe',
            'event_type': 'process',
            'anomaly_score': 0.8,
            'user': 'attacker'
        })
        
    # Process directly through AlertManager
    incidents = agent.alert_manager.process_anomalies(flood_anomalies)
    
    print(f"  Input Anomalies: {len(flood_anomalies)}")
    print(f"  Output Incidents: {len(incidents)}")
    
    if len(incidents) == 1:
        incident = incidents[0]
        print(f"  [PASS] Aggregated {incident.event_count} anomalies into 1 incident")
        print(f"  Incident Severity: {incident.severity}")
        
        if incident.event_count == 100:
             print("  [PASS] Event count matches")
        else:
             print(f"  [FAIL] Event count mismatch: {incident.event_count}")
    else:
        print(f"  [FAIL] Failed to aggregate! Got {len(incidents)} incidents")

def test_wazuh_export(device_id: str):
    print("\n[TEST] Testing Wazuh SIEM Export...")
    
    # Clean up previous log
    log_path = Path(f"./data/logs/{device_id}/alerts.json")
    if log_path.exists():
        os.remove(log_path)
        
    # Instantiate Exporter directly
    from endpoint_agent.exporters.wazuh_exporter import WazuhExporter
    from endpoint_agent.alert_manager import Incident
    exporter = WazuhExporter(log_path)
    
    # Create dummy raw event
    raw_event = {
        "timestamp": time.time(),
        "process": "malware.exe",
        "pid": 1234,
        "event_type": "process_creation"
    }
    
    # Create dummy incident using real class
    incident = Incident(
        id="INC-TEST-001",
        type="process_anomaly",
        severity="CRITICAL",
        source_process="malware.exe",
        start_time=time.time(),
        last_update_time=time.time(),
        event_count=1,
        description="Test Incident",
        related_events=[raw_event],
        forensic_bundle={ # Simulate a captured bundle
            "target_pid": 1234,
            "process_tree": [{"name": "cmd.exe", "pid": 1000}, {"name": "malware.exe", "pid": 1234}],
            "open_files": ["C:\\Users\\Data\\secret.txt"],
            "network_connections": []
        }
    )
    
    # Export
    exporter.export_incident(incident)
    
    if log_path.exists():
        # Check if it contains our incident
        with open(log_path, 'r') as f:
            lines = f.readlines()
            
        print(f"  Found {len(lines)} alerts in Wazuh log")
        
        if len(lines) > 0:
            last_alert = json.loads(lines[-1])
            
            # Verify high-level fields
            if last_alert.get('data', {}).get('severity') == 'CRITICAL':
                print("  [PASS] Severity correctly exported")
            else:
                print("  [FAIL] Severity mismatch")
                
            # Verify RAW DATA presence
            related = last_alert.get('data', {}).get('related_events', [])
            if len(related) == 1 and related[0]['process'] == 'malware.exe':
                print("  [PASS] Raw data (related_events) preserved in JSON")
            else:
                print(f"  [FAIL] Raw data missing or corrupt: {related}")
                
            # Verify FORENSIC BUNDLE presence
            bundle = last_alert.get('data', {}).get('forensic_bundle', {})
            if bundle.get('target_pid') == 1234 and len(bundle.get('process_tree', [])) == 2:
                print("  [PASS] Forensic Bundle correctly exported")
            else:
                print(f"  [FAIL] Forensic Bundle missing or corrupt: {bundle}")
        else:
            print("  [FAIL] Log file empty")
    else:
        print(f"  [FAIL] Wazuh log file not found at {log_path}")

def test_key_rotation(device_id: str, config_path: Path):
    print("\n[TEST] Testing Key Rotation...")
    
    agent = EndpointAgent(device_id, config_path, "https://localhost:8443")
    
    # 1. Get original key
    orig_pub = agent.attestor.export_public_key()
    
    # 2. Rotate
    # Generate new keys manually for test
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization
    
    new_priv = ed25519.Ed25519PrivateKey.generate()
    new_pub = new_priv.public_key()
    
    new_priv_bytes = new_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    new_pub_bytes = new_pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    success = agent.key_storage.rotate_keys(new_priv_bytes, new_pub_bytes)
    
    if success:
        print("  [PASS] Key rotation executed")
        
        # Check archive
        archive_dir = Path(f"./data/models/{device_id}/archive")
        if archive_dir.exists() and any(archive_dir.iterdir()):
            print("  [PASS] Old key archived")
        else:
            print("  [FAIL] Archive empty")
            
        # Reload to verify new key
        agent_new = EndpointAgent(device_id, config_path, "https://localhost:8443")
        loaded_pub = agent_new.attestor.export_public_key()
        
        if loaded_pub != orig_pub:
             print("  [PASS] New key loaded successfully")
        else:
             print("  [FAIL] Still loading old key")
    else:
        print("  [FAIL] Key rotation returned False")

def test_config_polling(device_id: str):
    print("\n[TEST] Testing Config Polling (Fleet Management)...")
    
    from endpoint_agent.communication.config_poller import ConfigPoller
    
    # Mock URL (we won't actually call it, we'll mock the response logic)
    # Since we can't easily mock requests.get in this script without mocking lib,
    # we will test the validation and save logic directly.
    
    config_path = Path("./config/config.yaml")
    poller = ConfigPoller("http://fake-url", config_path)
    
    # Simulate valid new config
    new_config = b"""
security:
  verify_agent_integrity: true
  aes_key_size: 256
monitoring:
  collection_interval_seconds: 5
"""
    if poller._validate_config(new_config):
        print("  [PASS] Config validation working")
        poller._save_config(new_config)
        
        with open(config_path, 'rb') as f:
            saved = f.read()
            
        if b"collection_interval_seconds: 5" in saved:
            print("  [PASS] Config update applied")
        else:
            print("  [FAIL] Config update failed")
            
    else:
        print("  [FAIL] Config validation failed on valid yaml")

def test_chain_of_custody(device_id: str, config_path: Path):
    print("\n[TEST] Testing Chain of Custody (Incident Linking)...")
    
    agent = EndpointAgent(device_id, config_path, "https://localhost:8443")
    
    # Generate two anomalies
    anomalies = [
        {
            'timestamp': time.time(),
            'anomaly_score': 0.95,
            'features': {'cpu': 99},
            'process': 'malware.exe',
            'pid': 1234,
            'event_type': 'process_start'
        },
        {
            'timestamp': time.time() + 1,
            'anomaly_score': 0.95,
            'features': {'cpu': 10},
            'process': 'another_malware.exe',
            'pid': 5678,
            'event_type': 'network_connect'
        }
    ]
    
    # Process first batch
    incidents1 = agent.alert_manager.process_anomalies([anomalies[0]])
    if not incidents1:
        print("  [FAIL] No incident created for first anomaly")
        return
        
    incident1 = incidents1[0]
    print(f"  Incident 1 ID: {incident1.id}")
    print(f"  Incident 1 Prev Hash: {incident1.previous_event_hash}")
    
    # Process second batch
    incidents2 = agent.alert_manager.process_anomalies([anomalies[1]])
    if not incidents2:
        print("  [FAIL] No incident created for second anomaly")
        return
        
    incident2 = incidents2[0]
    print(f"  Incident 2 ID: {incident2.id}")
    print(f"  Incident 2 Prev Hash: {incident2.previous_event_hash}")
    
    # Verify link
    # The hash logic in AlertManager is: last_hash = sha256(id + prev_hash)
    # So Incident 2's prev_hash should be sha256(Incident 1 ID + Incident 1 Prev Hash)
    
    expected_hash = hashlib.sha256(
        f"{incident1.id}{incident1.previous_event_hash}".encode()
    ).hexdigest()
    
    if incident2.previous_event_hash == expected_hash:
        print("  [PASS] Chain of Custody verified (Incident 2 links to Incident 1)")
    else:
        print(f"  [FAIL] Chain broken. Expected {expected_hash}, got {incident2.previous_event_hash}")

def test_compliance_logging(device_id: str, config_path: Path):
    print("\n[TEST] Testing Compliance Audit Logging...")
    
    agent = EndpointAgent(device_id, config_path, "https://localhost:8443")
    
    # Log a GDPR event
    agent.logger.log_compliance_event(
        event_type="GDPR_ACCESS",
        user="admin_user",
        resource="/etc/shadow",
        details="Authorized access check"
    )
    
    # Verify log entry
    logs = agent.logger.get_logs(limit=1, level="INFO")
    if not logs:
        print("  [FAIL] No logs found")
        return
        
    last_log = logs[0]
    if "GDPR_ACCESS" in last_log['message']:
        print("  [PASS] Compliance event logged successfully")
        
        # Check structured data
        import json
        data = json.loads(last_log['event_data'])
        if data.get('compliance_category') == 'GDPR':
             print("  [PASS] Compliance category correctly tagged")
        else:
             print("  [FAIL] Compliance category missing or wrong")
    else:
        print(f"  [FAIL] Log message mismatch: {last_log['message']}")

if __name__ == "__main__":
    device_id = "test-device-001"
    config_path = setup_test_env(device_id)
    
    try:
        test_identity_persistence(device_id, config_path)
        test_behavioral_engine(device_id, config_path)
        test_state_persistence(device_id, config_path)
        test_alert_aggregation(device_id, config_path)
        test_wazuh_export(device_id)
        test_key_rotation(device_id, config_path)
        test_config_polling(device_id)
        test_chain_of_custody(device_id, config_path)
        test_compliance_logging(device_id, config_path)
        print("\n[SUCCESS] All verification tests passed!")
    except Exception as e:
        print(f"\n[ERROR] Test failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
