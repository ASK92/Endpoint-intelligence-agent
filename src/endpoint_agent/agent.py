import sys
import time
import json
import psutil
import hashlib
import os
from pathlib import Path
from typing import Dict, List, Any, Tuple, Optional
from dataclasses import asdict
import numpy as np
from cryptography.hazmat.primitives import serialization

# Updated imports
from crypto.attestor import CryptographicEventAttestor, SecurityEvent
from audit.tamper_proof_logger import TamperProofLogger
from storage.secure_model_storage import SecureModelStorage
from storage.key_storage import SoftwareKeyStorage, KeyStorageProvider
from .communication.secure_channel import SecureCommunicationChannel
from .config.security_config import SecurityConfig
from .ml.behavioral_engine import BehavioralEngine
from .alert_manager import AlertManager, Incident
from .exporters.wazuh_exporter import WazuhExporter

class EndpointAgent:
    # ... (docstring) ...
    
    def __init__(
        self,
        device_id: str,
        config_path: Path,
        coordinator_url: str
    ):
        """
        Initialize endpoint agent with security-first configuration.
        """
        self.device_id = device_id
        self.config_path = config_path
        self.coordinator_url = coordinator_url
        
        # Load configuration
        self.config = SecurityConfig.from_yaml(config_path)
        if not self.config.validate():
            print("[CRITICAL] Configuration validation failed!")
            sys.exit(1)
        
        # Initialize tamper-proof logger first
        log_path = Path(f"./data/logs/{device_id}/audit.db")
        # Temporary attestor for logger initialization
        temp_attestor = CryptographicEventAttestor() 
        self.logger = TamperProofLogger(log_path, temp_attestor)
        
        self.logger.log("INFO", "EndpointAgent", "Starting endpoint agent initialization")
        
        # Initialize secure storage (for models)
        model_storage_path = Path(f"./data/models/{device_id}")
        self.model_storage = SecureModelStorage(
            model_storage_path,
            device_id,
            self.logger
        )
        
        # Initialize Key Storage (Abstraction)
        # In the future, we can check config to decide between SoftwareKeyStorage and TPMKeyStorage
        self.key_storage: KeyStorageProvider = SoftwareKeyStorage(
            model_storage_path, # Reusing same path for now
            device_id
        )
        
        # Initialize Identity (Keys)
        self._initialize_identity()
        
        # Update logger with persistent attestor
        self.logger.attestor = self.attestor
        
        # Verify agent integrity
        if self.config.verify_agent_integrity:
            if not self._verify_agent_integrity():
                self.logger.log("CRITICAL", "EndpointAgent", "Agent integrity check failed!")
                sys.exit(1)
        if self.config.verify_agent_integrity:
            if not self._verify_agent_integrity():
                self.logger.log("CRITICAL", "EndpointAgent", "Agent integrity check failed!")
                sys.exit(1)
        
        # Initialize Behavioral Engine
        self.behavioral_engine = BehavioralEngine(
            calibration_period_seconds=3600,
            contamination=self.config.isolation_forest_contamination
        )
        
        # Load persisted engine state
        self._load_engine_state()
        
        # Initialize Alert Manager
        self.alert_manager = AlertManager(
            aggregation_window_seconds=60,
            suppression_window_seconds=300
        )
        
        # Initialize Wazuh Exporter
        self.wazuh_exporter = WazuhExporter(
            log_path=Path(f"./data/logs/{device_id}/alerts.json")
        )
        
        # Initialize secure communication
        # Note: In a real deployment, certs would be provisioned via a separate enrollment process
        # Here we assume they exist in a specific path
        cert_path = Path(f"./config/certs/{device_id}")
        if cert_path.exists():
            self.comm_channel = SecureCommunicationChannel(
                coordinator_url=coordinator_url,
                client_cert_path=cert_path / "client.crt",
                client_key_path=cert_path / "client.key",
                ca_cert_path=cert_path / "ca.crt",
                server_cert_fingerprint="TODO_LOAD_FROM_CONFIG", # Should be in config
                device_id=device_id,
                private_key=self.attestor.private_key,
                logger=self.logger
            )
        else:
            self.logger.log("WARNING", "EndpointAgent", "Certificates not found - communication disabled")
            self.comm_channel = None
        
        # Event buffer for batch processing
        self.event_buffer: List[Tuple[SecurityEvent, bytes]] = []
        self.buffer_max_size = self.config.event_buffer_size
        
        # Monitoring state
        self.running = False
        
        self.logger.log("INFO", "EndpointAgent", "Agent initialized successfully")
    
    def _initialize_identity(self):
        """Initialize or load cryptographic identity"""
        keys = self.key_storage.load_keys()
        
        if keys:
            private_bytes, public_bytes = keys
            # Reconstruct attestor with loaded key
            private_key = serialization.load_pem_private_key(
                private_bytes, password=None
            )
            self.attestor = CryptographicEventAttestor(private_key)
            self.logger.log("INFO", "EndpointAgent", "Loaded persistent identity")
        else:
            # Generate new identity
            self.attestor = CryptographicEventAttestor()
            
            # Save it
            # Export as unencrypted PEM for internal storage since KeyStorageProvider handles encryption
            private_bytes = self.attestor.private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
            public_bytes = self.attestor.export_public_key()
            
            if self.key_storage.save_keys(private_bytes, public_bytes):
                self.logger.log("INFO", "EndpointAgent", "Generated and saved new identity")
            else:
                self.logger.log("CRITICAL", "EndpointAgent", "Failed to save identity!")

    def _load_engine_state(self):
        """Load behavioral engine state from storage"""
        state_data = self.model_storage.load_model()
        if state_data:
            self.behavioral_engine.load_state(state_data)
            self.logger.log("INFO", "EndpointAgent", f"Restored behavioral engine state (v{state_data.get('version')})")
        else:
            self.logger.log("INFO", "EndpointAgent", "No previous state found - starting fresh calibration")

    def _save_engine_state(self):
        """Save behavioral engine state to storage"""
        state = self.behavioral_engine.get_state()
        metadata = {
            'events_processed': state.total_events_processed,
            'is_calibrated': state.is_calibrated
        }
        self.model_storage.save_model(state, metadata)

    def _verify_agent_integrity(self) -> bool:
        """
        Verify integrity of agent binary and configuration.
        """
        # Compute SHA3-512 hash of agent binary
        agent_binary = Path(sys.argv[0])
        
        if not agent_binary.exists():
            self.logger.log("ERROR", "EndpointAgent", "Agent binary not found")
            return False
        
        with open(agent_binary, 'rb') as f:
            binary_hash = hashlib.sha3_512(f.read()).hexdigest()
        
        # Load expected hash from secure storage
        hash_file = Path(f"./data/integrity/{self.device_id}.hash")
        
        if not hash_file.exists():
            self.logger.log(
                "WARNING",
                "EndpointAgent",
                "No integrity hash found - first run"
            )
            # Store hash for future verification
            hash_file.parent.mkdir(parents=True, exist_ok=True)
            with open(hash_file, 'w') as f:
                f.write(binary_hash)
            try:
                os.chmod(hash_file, 0o400)
            except Exception:
                pass
            return True
        
        with open(hash_file, 'r') as f:
            expected_hash = f.read().strip()
        
        if binary_hash != expected_hash:
            self.logger.log(
                "CRITICAL",
                "EndpointAgent",
                f"Binary integrity check failed! Expected {expected_hash}, got {binary_hash}"
            )
            return False
        
        return True
    
    def _collect_system_events(self) -> List[Dict[str, Any]]:
        """
        Enhanced system event collection with comprehensive monitoring.
        """
        events = []
        
        try:
            # Collect process information with enhanced features
            # Optimization: Don't iterate ALL processes every time in production loop
            # For now, we limit to top CPU/Memory consumers or new processes
            for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_info', 'connections', 'create_time', 'cmdline']):
                try:
                    proc_info = proc.info
                    current_time = time.time()
                    
                    # Enhanced event with comprehensive features
                    event = {
                        'timestamp': current_time,
                        'process': proc_info['name'],
                        'pid': proc_info['pid'],
                        'user': proc_info['username'] or 'unknown',
                        'cpu_percent': proc_info['cpu_percent'],
                        'memory_mb': proc_info['memory_info'].rss / 1024 / 1024 if proc_info['memory_info'] else 0,
                        'connections': len(proc_info['connections']) if proc_info['connections'] else 0,
                        'remote_addr': '',
                        'event_type': 'process',
                        'create_time': proc_info['create_time'],
                        'cmdline': ' '.join(proc_info['cmdline']) if proc_info['cmdline'] else '',
                        'file_operations': 0,  # Will be populated by file monitoring
                        'registry_access': 0,  # Will be populated by registry monitoring
                        'network_connections': len(proc_info['connections']) if proc_info['connections'] else 0
                    }
                    
                    # Add network information if available
                    if proc_info['connections']:
                        for conn in proc_info['connections']:
                            if conn.raddr:
                                event['remote_addr'] = conn.raddr.ip
                                break
                    
                    # Add behavioral features
                    event.update(self._collect_behavioral_features(proc_info))
                    
                    events.append(event)
                    
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            
            # Collect file system events
            file_events = self._collect_file_events()
            events.extend(file_events)
            
            # Collect network events
            network_events = self._collect_network_events()
            events.extend(network_events)
            
            # Collect registry events (Windows)
            if os.name == 'nt':
                registry_events = self._collect_registry_events()
                events.extend(registry_events)
        
        except Exception as e:
            self.logger.log("ERROR", "EndpointAgent", f"Error collecting events: {e}")

        return events
    
    def _collect_behavioral_features(self, proc_info: Dict[str, Any]) -> Dict[str, Any]:
        """Collect behavioral features for process analysis."""
        features = {}
        try:
            if proc_info.get('create_time'):
                runtime = time.time() - proc_info['create_time']
                features['runtime_seconds'] = runtime
                features['is_long_running'] = 1 if runtime > 3600 else 0
            
            cmdline = proc_info.get('cmdline', [])
            if cmdline:
                features['cmdline_length'] = len(' '.join(cmdline))
                features['has_suspicious_args'] = 1 if any(
                    arg in ' '.join(cmdline).lower() 
                    for arg in ['-enc', '-e', 'iex', 'downloadstring', 'invoke-expression']
                ) else 0
            else:
                features['cmdline_length'] = 0
                features['has_suspicious_args'] = 0
            
            process_name = proc_info.get('name', '').lower()
            features['is_system_process'] = 1 if any(
                sys_proc in process_name for sys_proc in ['system', 'svchost', 'winlogon', 'csrss']
            ) else 0
            
            features['is_suspicious_process'] = 1 if any(
                sus_proc in process_name for sus_proc in ['powershell', 'cmd', 'wscript', 'cscript', 'rundll32']
            ) else 0
            
        except Exception:
            features = {
                'runtime_seconds': 0, 'is_long_running': 0, 'cmdline_length': 0,
                'has_suspicious_args': 0, 'is_system_process': 0, 'is_suspicious_process': 0
            }
        return features
    
    def _collect_file_events(self) -> List[Dict[str, Any]]:
        """Collect file system events for monitoring."""
        events = []
        try:
            current_time = time.time()
            for proc in psutil.process_iter(['pid', 'name', 'open_files']):
                try:
                    proc_info = proc.info
                    if proc_info.get('open_files'):
                        for file_info in proc_info['open_files'][:5]:
                            event = {
                                'timestamp': current_time,
                                'process': proc_info['name'],
                                'pid': proc_info['pid'],
                                'event_type': 'file_access',
                                'file_path': file_info.path,
                                'file_operations': 1,
                                'user': 'system',
                                'cpu_percent': 0, 'memory_mb': 0, 'connections': 0,
                                'remote_addr': '', 'registry_access': 0, 'network_connections': 0
                            }
                            events.append(event)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception as e:
            self.logger.log("ERROR", "EndpointAgent", f"Error collecting file events: {e}")
        return events
    
    def _collect_network_events(self) -> List[Dict[str, Any]]:
        """Collect network events for monitoring."""
        events = []
        try:
            current_time = time.time()
            for proc in psutil.process_iter(['pid', 'name', 'connections']):
                try:
                    proc_info = proc.info
                    if proc_info.get('connections'):
                        for conn in proc_info['connections']:
                            if conn.raddr:
                                event = {
                                    'timestamp': current_time,
                                    'process': proc_info['name'],
                                    'pid': proc_info['pid'],
                                    'event_type': 'network_connection',
                                    'remote_addr': conn.raddr.ip,
                                    'remote_port': conn.raddr.port,
                                    'local_port': conn.laddr.port if conn.laddr else 0,
                                    'connection_state': conn.status,
                                    'user': 'system',
                                    'cpu_percent': 0, 'memory_mb': 0, 'connections': 1,
                                    'file_operations': 0, 'registry_access': 0, 'network_connections': 1
                                }
                                events.append(event)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception as e:
            self.logger.log("ERROR", "EndpointAgent", f"Error collecting network events: {e}")
        return events
    
    def _collect_registry_events(self) -> List[Dict[str, Any]]:
        """Collect registry events for Windows monitoring."""
        events = []
        try:
            current_time = time.time()
            for proc in psutil.process_iter(['pid', 'name']):
                try:
                    proc_info = proc.info
                    if any(reg_proc in proc_info['name'].lower() for reg_proc in ['regedit', 'regsvr32', 'rundll32']):
                        event = {
                            'timestamp': current_time,
                            'process': proc_info['name'],
                            'pid': proc_info['pid'],
                            'event_type': 'registry_access',
                            'registry_access': 1,
                            'user': 'system',
                            'cpu_percent': 0, 'memory_mb': 0, 'connections': 0,
                            'remote_addr': '', 'file_operations': 0, 'network_connections': 0
                        }
                        events.append(event)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception as e:
            self.logger.log("ERROR", "EndpointAgent", f"Error collecting registry events: {e}")
        return events
    
    def _create_attested_event(
        self,
        anomaly: Dict[str, Any],
        sequence_number: int
    ) -> Tuple[SecurityEvent, bytes]:
        """
        Create cryptographically attested security event.
        """
        event = SecurityEvent(
            event_id=f"{self.device_id}-{sequence_number}",
            timestamp=time.time(),
            event_type=anomaly.get('event_type', 'unknown'),
            source_process=anomaly.get('process', ''),
            target_entity=anomaly.get('remote_addr', ''),
            user_context=anomaly.get('user', ''),
            network_destination=anomaly.get('remote_addr'),
            metadata=anomaly,
            previous_event_hash=self.attestor.last_event_hash,
            sequence_number=sequence_number
        )
        
        # Sign event
        signature, event_hash = self.attestor.sign_event(event)
        self.attestor.last_event_hash = event_hash
        self.attestor.sequence_counter += 1
        
        return event, signature
    
    def start_monitoring(self):
        """
        Start continuous endpoint monitoring and anomaly detection.
        """
        self.running = True
        self.logger.log("INFO", "EndpointAgent", "Started monitoring")
        
        try:
            while self.running:
                # Collect system events
                events = self._collect_system_events()
                
                # Update Behavioral Engine
                try:
                    anomalies = self.behavioral_engine.update(events)
                except Exception as e:
                    self.logger.log("ERROR", "EndpointAgent", f"Engine failed: {e}")
                    # Rollback
                    self.behavioral_engine = BehavioralEngine(3600, 0.01)
                    anomalies = []
                
                self._save_engine_state()
                
                if anomalies:
                    # Alert Manager Processing
                    incidents = self.alert_manager.process_anomalies(anomalies)
                    
                    if incidents:
                        self.logger.log("INFO", "EndpointAgent", f"Created {len(incidents)} incidents")
                        
                        for incident in incidents:
                            # Export to Wazuh
                            self.wazuh_exporter.export_incident(incident)
                            
                            event, sig = self._create_attested_event(
                                asdict(incident),
                                self.attestor.sequence_counter
                            )
                            self.event_buffer.append((event, sig))
                        
                        if len(self.event_buffer) >= self.buffer_max_size:
                            self._send_event_batch()
                
                time.sleep(self.config.collection_interval_seconds)
                
        except KeyboardInterrupt:
            self.logger.log("INFO", "EndpointAgent", "Stopped by user")
        except Exception as e:
            self.logger.log("ERROR", "EndpointAgent", f"Error: {e}")
        finally:
            self.stop_monitoring()
    
    def _send_event_batch(self):
        """
        Send batch of attested events to coordinator.
        """
        if not self.event_buffer:
            return
            
        if not self.comm_channel:
            self.logger.log(
                "WARNING",
                "EndpointAgent",
                f"Communication channel down. Dropping {len(self.event_buffer)} events (Production: Buffer to disk)"
            )
            self.event_buffer.clear()
            return
        
        # Convert events to dicts for transmission
        batch_data = {
            'events': [asdict(e[0]) for e in self.event_buffer],
            'signatures': [e[1].hex() for e in self.event_buffer],
            'device_id': self.device_id
        }
        
        # Send signed request
        response = self.comm_channel.send_signed_request(
            endpoint="/api/v1/events/batch",
            data=batch_data
        )
        
        if response:
            self.logger.log("INFO", "EndpointAgent", f"Successfully sent {len(self.event_buffer)} events")
            self.event_buffer.clear()
        else:
            self.logger.log("ERROR", "EndpointAgent", "Failed to send event batch")
            # In production, we would keep them in buffer or flush to disk
    
    def stop_monitoring(self):
        """Stop monitoring and cleanup"""
        self.running = False
        
        # Send remaining buffered events
        if self.event_buffer:
            self._send_event_batch()
        
        # Close communication channel
        if self.comm_channel:
            self.comm_channel.close()
        
        # Save final state
        self._save_engine_state()
        
        # Verify log integrity before shutdown
        if self.logger.verify_log_integrity():
            self.logger.log("INFO", "EndpointAgent", "Log integrity verified at shutdown")
        else:
            self.logger.log("CRITICAL", "EndpointAgent", "Log integrity check failed at shutdown!")
        
        self.logger.log("INFO", "EndpointAgent", "Agent stopped")
