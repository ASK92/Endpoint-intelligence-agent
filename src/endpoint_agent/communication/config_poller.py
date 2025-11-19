"""
Config Poller
Implements centralized fleet management by polling a remote URL for configuration updates.
"""

import time
import requests
import yaml
import hashlib
from pathlib import Path
from typing import Optional, Dict, Any

class ConfigPoller:
    """
    Periodically polls a central management server for config updates.
    """
    
    def __init__(self, config_url: str, local_config_path: Path, interval_seconds: int = 300):
        self.config_url = config_url
        self.local_config_path = local_config_path
        self.interval_seconds = interval_seconds
        self.last_check = 0.0
        self.current_hash = self._calculate_local_hash()
        
    def check_for_updates(self) -> bool:
        """
        Check if a new config is available.
        Returns True if config was updated.
        """
        if time.time() - self.last_check < self.interval_seconds:
            return False
            
        self.last_check = time.time()
        
        try:
            # In production, this would use mTLS and verify signatures
            response = requests.get(self.config_url, timeout=10)
            if response.status_code != 200:
                return False
                
            new_config_content = response.content
            new_hash = hashlib.sha256(new_config_content).hexdigest()
            
            if new_hash != self.current_hash:
                # Validate before saving
                if self._validate_config(new_config_content):
                    self._save_config(new_config_content)
                    self.current_hash = new_hash
                    return True
                    
            return False
            
        except Exception as e:
            print(f"Config poll failed: {e}")
            return False
            
    def _validate_config(self, content: bytes) -> bool:
        """Basic YAML validation"""
        try:
            yaml.safe_load(content)
            return True
        except yaml.YAMLError:
            return False
            
    def _save_config(self, content: bytes):
        """Atomic write of new config"""
        temp_path = self.local_config_path.with_suffix('.tmp')
        with open(temp_path, 'wb') as f:
            f.write(content)
        
        # Atomic rename
        temp_path.replace(self.local_config_path)
        
    def _calculate_local_hash(self) -> str:
        if not self.local_config_path.exists():
            return ""
        with open(self.local_config_path, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
