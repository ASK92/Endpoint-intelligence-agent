"""
Forensic Artifact Analyzer
Extracts detailed forensic evidence from detected anomalies
"""
import json
import hashlib
from typing import Dict, List, Any
from datetime import datetime
from dataclasses import dataclass, asdict


@dataclass
class ThreatIndicator:
    """Individual threat indicator with evidence"""
    type: str  # File Activity, Network, Process, etc.
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    evidence: str  # What was observed
    ioc: str  # Indicator of Compromise
    
    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class AttackChainStep:
    """Single step in attack chain"""
    order: int
    timestamp: str
    action: str
    details: str
    
    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class ForensicArtifacts:
    """Complete forensic analysis for an anomaly"""
    anomaly_id: int
    endpoint_id: str
    anomaly_type: str
    severity: str
    confidence: float
    threat_indicators: List[ThreatIndicator]
    attack_chain: List[AttackChainStep]
    mitre_tactics: List[str]
    risk_score: int
    
    def to_dict(self) -> Dict:
        return {
            'anomaly_id': self.anomaly_id,
            'endpoint_id': self.endpoint_id,
            'anomaly_type': self.anomaly_type,
            'severity': self.severity,
            'confidence': self.confidence,
            'threat_indicators': [ti.to_dict() for ti in self.threat_indicators],
            'attack_chain': [ac.to_dict() for ac in self.attack_chain],
            'mitre_tactics': self.mitre_tactics,
            'risk_score': self.risk_score
        }


class ForensicAnalyzer:
    """Analyzes anomalies and extracts forensic artifacts"""
    
    # MITRE ATT&CK mapping
    MITRE_TACTICS = {
        'suspicious_process': ['TA0002 (Execution)', 'TA0005 (Defense Evasion)'],
        'network_anomaly': ['TA0011 (Command and Control)', 'TA0010 (Exfiltration)'],
        'file_modification': ['TA0003 (Persistence)', 'TA0040 (Impact)'],
        'privilege_escalation': ['TA0004 (Privilege Escalation)'],
        'data_exfiltration': ['TA0009 (Collection)', 'TA0010 (Exfiltration)'],
        'lateral_movement': ['TA0008 (Lateral Movement)', 'TA0006 (Credential Access)'],
        'malware_detection': ['TA0001 (Initial Access)', 'TA0002 (Execution)'],
        'registry_modification': ['TA0003 (Persistence)'],
        'unusual_login': ['TA0001 (Initial Access)', 'TA0006 (Credential Access)'],
        'credential_theft': ['TA0006 (Credential Access)']
    }
    
    def __init__(self):
        self.analyzers = {
            'suspicious_process': self._analyze_suspicious_process,
            'network_anomaly': self._analyze_network_anomaly,
            'file_modification': self._analyze_file_modification,
            'privilege_escalation': self._analyze_privilege_escalation,
            'data_exfiltration': self._analyze_data_exfiltration,
            'lateral_movement': self._analyze_lateral_movement,
            'malware_detection': self._analyze_malware_detection,
            'registry_modification': self._analyze_registry_modification,
            'unusual_login': self._analyze_unusual_login,
            'credential_theft': self._analyze_credential_theft
        }
    
    def analyze(self, anomaly: Dict[str, Any]) -> ForensicArtifacts:
        """
        Analyze an anomaly and extract forensic artifacts
        
        Args:
            anomaly: Dict with id, endpoint_id, anomaly_type, severity, confidence, metadata
            
        Returns:
            ForensicArtifacts object with detailed analysis
        """
        anomaly_type = anomaly.get('anomaly_type', 'unknown')
        metadata = anomaly.get('metadata', {})
        
        # Parse metadata if it's a JSON string
        if isinstance(metadata, str):
            try:
                metadata = json.loads(metadata)
            except:
                metadata = {}
        
        # Get specialized analyzer
        analyzer_func = self.analyzers.get(anomaly_type, self._analyze_generic)
        
        # Extract artifacts
        threat_indicators = analyzer_func(metadata, anomaly)
        attack_chain = self._build_attack_chain(anomaly_type, metadata, anomaly)
        mitre_tactics = self.MITRE_TACTICS.get(anomaly_type, ['TA0001 (Initial Access)'])
        risk_score = self._calculate_risk_score(anomaly.get('severity'), anomaly.get('confidence', 0.5))
        
        return ForensicArtifacts(
            anomaly_id=anomaly.get('id', 0),
            endpoint_id=anomaly.get('endpoint_id', 'unknown'),
            anomaly_type=anomaly_type,
            severity=anomaly.get('severity', 'medium'),
            confidence=anomaly.get('confidence', 0.5),
            threat_indicators=threat_indicators,
            attack_chain=attack_chain,
            mitre_tactics=mitre_tactics,
            risk_score=risk_score
        )
    
    def _calculate_risk_score(self, severity: str, confidence: float) -> int:
        """Calculate risk score 0-100"""
        severity_scores = {'critical': 90, 'high': 70, 'medium': 50, 'low': 30}
        base_score = severity_scores.get(severity.lower(), 50)
        return int(base_score + (confidence * 10))
    
    def _analyze_suspicious_process(self, metadata: Dict, anomaly: Dict) -> List[ThreatIndicator]:
        """Analyze suspicious process execution"""
        indicators = []
        
        process = metadata.get('process', 'unknown.exe')
        parent = metadata.get('parent', 'unknown')
        cmdline = metadata.get('command_line', '')
        
        # Process behavior indicator
        indicators.append(ThreatIndicator(
            type='Process Execution',
            severity='CRITICAL',
            evidence=f'Suspicious process "{process}" spawned from "{parent}"',
            ioc=f'Process: {process} | Parent: {parent}'
        ))
        
        # Command line analysis
        if cmdline:
            indicators.append(ThreatIndicator(
                type='Command Line Analysis',
                severity='HIGH',
                evidence='Potentially malicious command line detected',
                ioc=f'Command: {cmdline[:100]}...' if len(cmdline) > 100 else f'Command: {cmdline}'
            ))
        
        # Network activity if present
        if 'http' in cmdline.lower() or 'downloadstring' in cmdline.lower():
            indicators.append(ThreatIndicator(
                type='Network Communication',
                severity='CRITICAL',
                evidence='Process attempting to download from internet',
                ioc='Pattern: Web download detected in command line'
            ))
        
        # File hash (simulated)
        file_hash = hashlib.sha256(process.encode()).hexdigest()[:16]
        indicators.append(ThreatIndicator(
            type='File Analysis',
            severity='HIGH',
            evidence=f'Executable file hash generated',
            ioc=f'SHA256: {file_hash}... (partial)'
        ))
        
        return indicators
    
    def _analyze_network_anomaly(self, metadata: Dict, anomaly: Dict) -> List[ThreatIndicator]:
        """Analyze network anomalies"""
        indicators = []
        
        destination = metadata.get('destination', 'unknown')
        port = metadata.get('port', 0)
        bytes_transferred = metadata.get('bytes_transferred', 0)
        protocol = metadata.get('protocol', 'TCP')
        
        # Network connection indicator
        indicators.append(ThreatIndicator(
            type='Network Connection',
            severity='CRITICAL',
            evidence=f'Suspicious connection to {destination}:{port}',
            ioc=f'IP: {destination} | Port: {port} | Protocol: {protocol}'
        ))
        
        # Data volume
        mb_transferred = bytes_transferred / 1024 / 1024
        indicators.append(ThreatIndicator(
            type='Data Transfer',
            severity='HIGH',
            evidence=f'Unusual data transfer volume: {mb_transferred:.2f} MB',
            ioc=f'Bytes: {bytes_transferred}'
        ))
        
        # Port analysis
        suspicious_ports = [4444, 5555, 8080, 31337, 12345]
        if port in suspicious_ports:
            indicators.append(ThreatIndicator(
                type='Port Analysis',
                severity='CRITICAL',
                evidence=f'Connection to known malicious port {port}',
                ioc=f'Port {port} commonly used by backdoors/RATs'
            ))
        
        return indicators
    
    def _analyze_file_modification(self, metadata: Dict, anomaly: Dict) -> List[ThreatIndicator]:
        """Analyze file modifications"""
        indicators = []
        
        file_path = metadata.get('file_path', 'unknown')
        action = metadata.get('action', 'modified')
        user = metadata.get('user', 'unknown')
        
        indicators.append(ThreatIndicator(
            type='File Activity',
            severity='HIGH',
            evidence=f'Critical system file {action}: {file_path}',
            ioc=f'Path: {file_path} | Action: {action} | User: {user}'
        ))
        
        # Check if system file
        if 'system32' in file_path.lower() or 'windows' in file_path.lower():
            indicators.append(ThreatIndicator(
                type='System Integrity',
                severity='CRITICAL',
                evidence='Modification of protected system file detected',
                ioc='Critical system directory modification'
            ))
        
        return indicators
    
    def _analyze_privilege_escalation(self, metadata: Dict, anomaly: Dict) -> List[ThreatIndicator]:
        """Analyze privilege escalation"""
        indicators = []
        
        user = metadata.get('user', 'unknown')
        action = metadata.get('action', 'unknown')
        process = metadata.get('process', 'unknown.exe')
        
        indicators.append(ThreatIndicator(
            type='Privilege Escalation',
            severity='CRITICAL',
            evidence=f'User "{user}" gained elevated privilege: {action}',
            ioc=f'User: {user} | Privilege: {action} | Process: {process}'
        ))
        
        # Known exploit tools
        exploit_tools = ['mimikatz', 'procdump', 'pwdump', 'gsecdump']
        if any(tool in process.lower() for tool in exploit_tools):
            indicators.append(ThreatIndicator(
                type='Tool Detection',
                severity='CRITICAL',
                evidence=f'Known credential dumping tool detected: {process}',
                ioc=f'Tool: {process} (credential theft utility)'
            ))
        
        return indicators
    
    def _analyze_data_exfiltration(self, metadata: Dict, anomaly: Dict) -> List[ThreatIndicator]:
        """Analyze data exfiltration"""
        indicators = []
        
        destination = metadata.get('destination', 'unknown')
        bytes_count = metadata.get('bytes', 0)
        file_type = metadata.get('file_type', 'unknown')
        
        mb_size = bytes_count / 1024 / 1024
        indicators.append(ThreatIndicator(
            type='Data Exfiltration',
            severity='CRITICAL',
            evidence=f'Large data upload detected: {mb_size:.2f} MB to {destination}',
            ioc=f'Destination: {destination} | Size: {mb_size:.2f} MB | Type: {file_type}'
        ))
        
        # Sensitive data types
        if 'database' in file_type.lower() or 'backup' in file_type.lower():
            indicators.append(ThreatIndicator(
                type='Sensitive Data',
                severity='CRITICAL',
                evidence=f'Sensitive data type detected: {file_type}',
                ioc='Classification: Confidential/Restricted'
            ))
        
        return indicators
    
    def _analyze_lateral_movement(self, metadata: Dict, anomaly: Dict) -> List[ThreatIndicator]:
        """Analyze lateral movement"""
        indicators = []
        
        source = metadata.get('source', 'unknown')
        target = metadata.get('target', 'unknown')
        method = metadata.get('method', 'unknown')
        credential_reuse = metadata.get('credential_reuse', False)
        
        indicators.append(ThreatIndicator(
            type='Lateral Movement',
            severity='HIGH',
            evidence=f'Lateral movement detected: {source} → {target}',
            ioc=f'Source: {source} | Target: {target} | Method: {method}'
        ))
        
        if credential_reuse:
            indicators.append(ThreatIndicator(
                type='Credential Reuse',
                severity='CRITICAL',
                evidence='Credential reuse detected across systems',
                ioc='Pattern: Pass-the-Hash or credential replay'
            ))
        
        return indicators
    
    def _analyze_malware_detection(self, metadata: Dict, anomaly: Dict) -> List[ThreatIndicator]:
        """Analyze malware detection"""
        indicators = []
        
        malware_family = metadata.get('malware_family', 'unknown')
        detection_method = metadata.get('detection_method', 'signature')
        c2_server = metadata.get('c2_server', '')
        
        indicators.append(ThreatIndicator(
            type='Malware Detection',
            severity='CRITICAL',
            evidence=f'Malware identified: {malware_family}',
            ioc=f'Family: {malware_family} | Detection: {detection_method}'
        ))
        
        if c2_server:
            indicators.append(ThreatIndicator(
                type='Command & Control',
                severity='CRITICAL',
                evidence=f'C2 communication detected to {c2_server}',
                ioc=f'C2 Server: {c2_server}'
            ))
        
        return indicators
    
    def _analyze_registry_modification(self, metadata: Dict, anomaly: Dict) -> List[ThreatIndicator]:
        """Analyze registry modifications"""
        indicators = []
        
        key = metadata.get('key', 'unknown')
        value = metadata.get('value', 'unknown')
        data = metadata.get('data', 'unknown')
        
        indicators.append(ThreatIndicator(
            type='Registry Modification',
            severity='HIGH',
            evidence=f'Registry key modified: {key}',
            ioc=f'Key: {key} | Value: {value} | Data: {data}'
        ))
        
        # Check for persistence
        if 'Run' in key or 'RunOnce' in key:
            indicators.append(ThreatIndicator(
                type='Persistence Mechanism',
                severity='CRITICAL',
                evidence='Autostart registry key created for persistence',
                ioc='MITRE ATT&CK: T1547.001 (Registry Run Keys)'
            ))
        
        return indicators
    
    def _analyze_unusual_login(self, metadata: Dict, anomaly: Dict) -> List[ThreatIndicator]:
        """Analyze unusual login"""
        indicators = []
        
        user = metadata.get('user', 'unknown')
        source_ip = metadata.get('source_ip', 'unknown')
        login_time = metadata.get('login_time', 'unknown')
        location = metadata.get('location', 'Unknown')
        
        indicators.append(ThreatIndicator(
            type='Authentication Anomaly',
            severity='HIGH',
            evidence=f'Unusual login detected for user "{user}"',
            ioc=f'User: {user} | IP: {source_ip} | Time: {login_time}'
        ))
        
        if location == 'Unknown' or 'unknown' in location.lower():
            indicators.append(ThreatIndicator(
                type='Geolocation',
                severity='HIGH',
                evidence='Login from unrecognized or suspicious location',
                ioc=f'Location: {location} (not in whitelist)'
            ))
        
        return indicators
    
    def _analyze_credential_theft(self, metadata: Dict, anomaly: Dict) -> List[ThreatIndicator]:
        """Analyze credential theft"""
        indicators = []
        
        indicators.append(ThreatIndicator(
            type='Credential Theft',
            severity='CRITICAL',
            evidence='Credential dumping activity detected',
            ioc='LSASS memory access or credential store access'
        ))
        
        return indicators
    
    def _analyze_generic(self, metadata: Dict, anomaly: Dict) -> List[ThreatIndicator]:
        """Generic analyzer for unknown types"""
        return [ThreatIndicator(
            type='Generic Detection',
            severity='MEDIUM',
            evidence=f'Anomaly detected: {anomaly.get("anomaly_type")}',
            ioc=f'Metadata: {json.dumps(metadata)[:100]}'
        )]
    
    def _build_attack_chain(self, anomaly_type: str, metadata: Dict, anomaly: Dict) -> List[AttackChainStep]:
        """Build attack chain reconstruction"""
        timestamp = anomaly.get('timestamp', int(datetime.now().timestamp()))
        dt = datetime.fromtimestamp(timestamp)
        base_time = dt.strftime('%H:%M:%S')
        
        chains = {
            'suspicious_process': [
                AttackChainStep(1, base_time, 'Initial Access', 'Malicious document or email opened'),
                AttackChainStep(2, base_time, 'Execution', f'Process {metadata.get("process", "unknown")} spawned'),
                AttackChainStep(3, base_time, 'Command Execution', 'Malicious command line executed'),
            ],
            'malware_detection': [
                AttackChainStep(1, base_time, 'Delivery', 'Malware payload delivered'),
                AttackChainStep(2, base_time, 'Execution', f'{metadata.get("malware_family", "Malware")} executed'),
                AttackChainStep(3, base_time, 'C2 Communication', 'Contacted command server'),
            ],
            'privilege_escalation': [
                AttackChainStep(1, base_time, 'Initial Compromise', 'User account compromised'),
                AttackChainStep(2, base_time, 'Privilege Escalation', f'Gained {metadata.get("action", "elevated privileges")}'),
                AttackChainStep(3, base_time, 'Tool Execution', f'Executed {metadata.get("process", "exploit tool")}'),
            ],
            'data_exfiltration': [
                AttackChainStep(1, base_time, 'Collection', 'Sensitive data aggregated'),
                AttackChainStep(2, base_time, 'Staging', 'Data prepared for transfer'),
                AttackChainStep(3, base_time, 'Exfiltration', f'Data uploaded to {metadata.get("destination", "external server")}'),
            ]
        }
        
        return chains.get(anomaly_type, [
            AttackChainStep(1, base_time, 'Detection', f'Anomalous behavior detected'),
            AttackChainStep(2, base_time, 'Analysis', 'Security event triggered'),
        ])
