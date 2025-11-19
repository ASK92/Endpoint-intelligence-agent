"""Script to run the endpoint agent"""

import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from endpoint_agent import EndpointAgent


def main():
    device_id = "endpoint-dev-001"
    config_path = Path(__file__).parent.parent / "config" / "config.yaml"
    coordinator_url = "https://localhost:8443"
    
    print(f"Starting Endpoint Agent (Device: {device_id})")
    print(f"Config: {config_path}")
    
    agent = EndpointAgent(device_id, config_path, coordinator_url)
    
    # For testing, run limited monitoring
    print("\nAgent initialized successfully!")
    print("Press Ctrl+C to stop\n")
    
    agent.start_monitoring()


if __name__ == "__main__":
    main()
