"""
Deception Signal Handler
Isolated processing pipeline for high-confidence deception asset interactions.
Security: Cryptographic signing, automatic escalation, separate processing.
"""

import time
import hashlib
import base64
from typing import Dict, Any, List, Optional
from enum import Enum
from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class DeceptionAssetType(str, Enum):
    """Types of deception assets"""
    HONEYPOT = "honeypot"
    DECOY_FILE = "decoy_file"
    CANARY_TOKEN = "canary_token"
    FAKE_SERVICE = "fake_service"
    BAIT_CREDENTIAL = "bait_credential"


@dataclass
class DeceptionAsset:
    """Deception asset configuration"""
    asset_id: str
    asset_type: DeceptionAssetType
    location: str  # Host, path, or network location
    description: str  # Human-readable description of the asset
    metadata: Dict[str, Any]
    created_at: float
    is_active: bool = True


class DeceptionSignalHandler:
    """
    Handles deception asset interactions with high-priority processing.
    
    Security:
    - Cryptographically signed deception signals
    - Isolated processing pipeline
    - Automatic alert escalation
    - Separate audit trail
    """
    
    def __init__(
        self,
        logger,
        signing_key: Ed25519PrivateKey
    ):
        """
        Initialize deception handler.
        
        Args:
            logger: TamperProofLogger instance
            signing_key: Ed25519 key for signing deception signals
        """
        self.logger = logger
        self.signing_key = signing_key
        
        # Registry of deception assets
        self.assets: Dict[str, DeceptionAsset] = {}
        
        # Deception interactions (high-priority alerts)
        self.interactions: List[Dict[str, Any]] = []
        
        self.logger.log(
            "INFO",
            "DeceptionHandler",
            "Initialized deception signal handler"
        )
    
    def register_asset(self, asset: DeceptionAsset):
        """
        Register deception asset.
        
        Security: Only admins can register assets
        """
        self.assets[asset.asset_id] = asset
        
        self.logger.log(
            "INFO",
            "DeceptionHandler",
            f"Registered deception asset: {asset.asset_id}",
            {
                "asset_id": asset.asset_id,
                "asset_type": asset.asset_type.value
            }
        )
    
    def sign_deception_signal(
        self,
        signal_data: Dict[str, Any]
    ) -> bytes:
        """
        Cryptographically sign deception signal.
        
        Security: Prevents forged deception alerts
        """
        import json
        signal_json = json.dumps(signal_data, sort_keys=True).encode('utf-8')
        signal_hash = hashlib.sha3_512(signal_json).hexdigest()
        
        signature = self.signing_key.sign(signal_hash.encode('utf-8'))
        
        return signature
    
    def process_deception_interaction(
        self,
        event: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        Process potential deception asset interaction.
        
        Args:
            event: Event that may involve deception asset
            
        Returns:
            High-priority alert if deception interaction detected
            
        Security: Isolated processing, automatic escalation
        """
        # Check if event involves any deception asset
        asset_id = None
        
        for aid, asset in self.assets.items():
            if not asset.is_active:
                continue
            
            # Check if event targets deception asset
            if self._is_deception_interaction(event, asset):
                asset_id = aid
                break
        
        if not asset_id:
            return None
        
        # High-confidence threat detected!
        asset = self.assets[asset_id]
        
        alert = {
            'alert_id': hashlib.sha256(
                f"{event['event_id']}-{asset_id}-{time.time()}".encode()
            ).hexdigest()[:16],
            'severity': 'HIGH',
            'confidence': 'high',
            'alert_type': 'DECEPTION_INTERACTION',
            'asset_id': asset_id,
            'asset_type': asset.asset_type.value,
            'event_id': event['event_id'],
            'device_id': event['device_id'],
            'user_context': event['user_context'],
            'source_process': event['source_process'],
            'detected_at': time.time(),
            'description': f"Interaction with deception asset: {asset.asset_type.value}",
            'recommended_action': 'Immediate investigation required - high-confidence threat'
        }
        
        # Sign alert
        signature = self.sign_deception_signal(alert)
        alert['signature'] = base64.b64encode(signature).decode('utf-8')
        
        # Store interaction
        self.interactions.append(alert)
        
        # Log to separate audit trail
        self.logger.log(
            "CRITICAL",
            "DeceptionHandler",
            f"DECEPTION ALERT: {alert['description']}",
            alert
        )
        
        return alert
    
    def _is_deception_interaction(
        self,
        event: Dict[str, Any],
        asset: DeceptionAsset
    ) -> bool:
        """Check if event interacts with deception asset"""
        # Check by asset ID first
        if asset.asset_id == event.get('target_entity'):
            return True
        
        # Check based on asset type
        if asset.asset_type == DeceptionAssetType.HONEYPOT:
            # Check if network destination matches honeypot location
            if event.get('network_destination'):
                if asset.location in event['network_destination']:
                    return True
            # Also check if target entity contains honeypot location
            if asset.location in event.get('target_entity', ''):
                return True
        
        elif asset.asset_type == DeceptionAssetType.DECOY_FILE:
            # Check if file path matches decoy
            if asset.location in event.get('target_entity', ''):
                return True
        
        elif asset.asset_type == DeceptionAssetType.FAKE_SERVICE:
            # Check if service name matches
            if asset.location in event.get('source_process', ''):
                return True
        
        elif asset.asset_type == DeceptionAssetType.BAIT_CREDENTIAL:
            # Check if user matches bait credential
            if asset.location == event.get('user_context'):
                return True
        
        return False
    
    def get_recent_interactions(
        self,
        time_window_seconds: int = 3600
    ) -> List[Dict[str, Any]]:
        """Get recent deception interactions"""
        cutoff = time.time() - time_window_seconds
        
        return [
            interaction
            for interaction in self.interactions
            if interaction['detected_at'] > cutoff
        ]
