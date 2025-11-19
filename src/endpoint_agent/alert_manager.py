"""
Alert Manager & Incident Aggregator
Responsible for reducing SOC fatigue by aggregating raw anomalies into high-fidelity incidents.
"""

import time
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field
import hashlib
from .forensics.collector import ForensicCollector, ForensicBundle

@dataclass
class Incident:
    """Represents an aggregated security incident"""
    id: str
    type: str
    severity: str
    source_process: str
    start_time: float
    last_update_time: float
    event_count: int
    description: str
    related_events: List[Dict[str, Any]] = field(default_factory=list)
    forensic_bundle: Optional[Dict[str, Any]] = None # Serialized bundle
    previous_event_hash: Optional[str] = None # Chain of Custody link
    status: str = "OPEN"

class AlertManager:
    """
    Manages the lifecycle of alerts to prevent fatigue.
    Features: Aggregation, Suppression, Prioritization, Forensics, and Chain of Custody.
    """
    
    def __init__(
        self,
        aggregation_window_seconds: int = 60,
        suppression_window_seconds: int = 300
    ):
        self.aggregation_window = aggregation_window_seconds
        self.suppression_window = suppression_window_seconds
        self.forensic_collector = ForensicCollector()
        
        # Active incidents keyed by aggregation key
        self.active_incidents: Dict[str, Incident] = {}
        
        # History of sent alerts for suppression
        self.alert_history: Dict[str, float] = {}
        
        # Chain of Custody: Hash of the last created incident
        self.last_incident_hash: str = "0000000000000000000000000000000000000000000000000000000000000000"
        
    def process_anomalies(self, anomalies: List[Dict[str, Any]]) -> List[Incident]:
        """
        Process a batch of raw anomalies and return actionable Incidents.
        """
        current_time = time.time()
        new_incidents = []
        
        # 1. Cleanup old incidents (force close if inactive)
        self._cleanup_incidents(current_time)
        
        for anomaly in anomalies:
            # Generate aggregation key (e.g., process_name + anomaly_type)
            key = self._generate_key(anomaly)
            
            if key in self.active_incidents:
                # Update existing incident
                incident = self.active_incidents[key]
                incident.event_count += 1
                incident.last_update_time = current_time
                incident.related_events.append(anomaly)
                
                # Escalate severity if count gets high
                if incident.event_count > 50 and incident.severity != "CRITICAL":
                    incident.severity = "CRITICAL"
                    incident.description = f"[ESCALATED] {incident.description}"
                    # Trigger forensics on escalation
                    self._attach_forensics(incident, anomaly)
                    
            else:
                # Create new incident
                severity = self._determine_severity(anomaly)
                
                # Check suppression (unless Critical)
                if severity != "CRITICAL" and self._is_suppressed(key, current_time):
                    continue
                    
                incident = Incident(
                    id=hashlib.sha256(f"{key}{current_time}".encode()).hexdigest()[:12],
                    type=anomaly.get('event_type', 'unknown'),
                    severity=severity,
                    source_process=anomaly.get('process', 'unknown'),
                    start_time=current_time,
                    last_update_time=current_time,
                    event_count=1,
                    description=self._generate_description(anomaly),
                    related_events=[anomaly],
                    previous_event_hash=self.last_incident_hash
                )
                
                # Update chain hash
                # We hash the Incident ID + Previous Hash to create the link
                self.last_incident_hash = hashlib.sha256(
                    f"{incident.id}{incident.previous_event_hash}".encode()
                ).hexdigest()
                
                # Trigger forensics for CRITICAL incidents
                if severity == "CRITICAL":
                    self._attach_forensics(incident, anomaly)
                
                self.active_incidents[key] = incident
                new_incidents.append(incident)
                
                # Mark as sent for suppression logic
                self.alert_history[key] = current_time
                
        return new_incidents

    def _attach_forensics(self, incident: Incident, anomaly: Dict[str, Any]):
        """Collect and attach forensic bundle to incident"""
        pid = anomaly.get('pid')
        if pid and not incident.forensic_bundle:
            bundle = self.forensic_collector.collect_artifacts(pid)
            if bundle:
                incident.forensic_bundle = asdict(bundle)

    def _generate_key(self, anomaly: Dict[str, Any]) -> str:
        """Generate a unique key for aggregation"""
        process = anomaly.get('process', 'unknown')
        event_type = anomaly.get('event_type', 'unknown')
        # Group by process and type
        return f"{process}:{event_type}"
        
    def _determine_severity(self, anomaly: Dict[str, Any]) -> str:
        """Determine severity based on anomaly score and type"""
        # Velocity alerts are always Critical
        if anomaly.get('event_type') == 'velocity_alert':
            return "CRITICAL"
            
        score = anomaly.get('anomaly_score', 0.0)
        if score > 0.9:
            return "CRITICAL"
        elif score > 0.7:
            return "HIGH"
        elif score > 0.5:
            return "MEDIUM"
        else:
            return "INFO"
            
    def _generate_description(self, anomaly: Dict[str, Any]) -> str:
        """Generate human-readable description"""
        if anomaly.get('event_type') == 'velocity_alert':
            return anomaly.get('description', 'High velocity activity detected')
            
        process = anomaly.get('process', 'unknown')
        score = anomaly.get('anomaly_score', 0.0)
        return f"Anomalous behavior detected in {process} (Score: {score:.2f})"
        
    def _is_suppressed(self, key: str, current_time: float) -> bool:
        """Check if alert should be suppressed"""
        last_sent = self.alert_history.get(key, 0)
        return (current_time - last_sent) < self.suppression_window
        
    def _cleanup_incidents(self, current_time: float):
        """Close incidents that haven't seen updates recently"""
        keys_to_remove = []
        for key, incident in self.active_incidents.items():
            # If no new events for aggregation window, close it
            if (current_time - incident.last_update_time) > self.aggregation_window:
                keys_to_remove.append(key)
                
        for key in keys_to_remove:
            del self.active_incidents[key]
