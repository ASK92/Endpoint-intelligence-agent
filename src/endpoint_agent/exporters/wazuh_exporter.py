"""
Wazuh SIEM Exporter
Exports alerts to a JSON file that can be monitored by the Wazuh Agent.
"""

import json
import time
from pathlib import Path
from typing import Dict, Any
from dataclasses import asdict

class WazuhExporter:
    """
    Writes alerts to a JSON file for Wazuh ingestion.
    Format follows Wazuh JSON log standard.
    """
    
    def __init__(self, log_path: Path = Path("./data/logs/alerts.json")):
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        
    def export_incident(self, incident: Any):
        """
        Export an Incident object to the Wazuh log file.
        """
        try:
            # Convert incident to dict
            if hasattr(incident, '__dataclass_fields__'):
                data = asdict(incident)
            else:
                data = incident
                
            # Format for Wazuh
            # We wrap it in a structure that Wazuh decoders can easily parse
            wazuh_alert = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000%z"),
                "agent_component": "endpoint-intelligence-agent",
                "alert_type": "incident",
                "severity": data.get('severity', 'INFO'),
                "data": data
            }
            
            # Append to log file (JSON Lines format)
            with open(self.log_path, 'a') as f:
                f.write(json.dumps(wazuh_alert) + "\n")
                
            return True
        except Exception as e:
            print(f"Failed to export to Wazuh: {e}")
            return False
