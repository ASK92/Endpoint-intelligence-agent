"""
Locust Load Test for Coordinator API
Simulates thousands of concurrent endpoints submitting events.
"""

import time
import json
import base64
import hashlib
from locust import HttpUser, task, between, events
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class EndpointUser(HttpUser):
    """
    Simulates an endpoint agent submitting events.
    
    Load Test Scenarios:
    - Authentication (JWT token retrieval)
    - Event submission (signed events)
    - Correlation queries
    - Graph queries
    """
    
    # Wait 1-5 seconds between tasks
    wait_time = between(1, 5)
    
    # Track metrics
    events_submitted = 0
    auth_failures = 0
    
    def on_start(self):
        """Initialize endpoint - register and authenticate"""
        # Generate Ed25519 keypair for this endpoint
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()
        self.device_id = f"load-test-device-{self.user_id}"
        self.sequence_number = 0
        self.last_event_hash = ""
        
        # Authenticate
        self.login()
    
    def login(self):
        """Authenticate and get JWT token"""
        response = self.client.post(
            "/api/v1/token",
            data={
                "username": "engineer",  # Need to create this user
                "password": "test_password"
            }
        )
        
        if response.status_code == 200:
            self.token = response.json()["access_token"]
            self.headers = {
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json"
            }
        else:
            self.auth_failures += 1
            print(f"Authentication failed: {response.status_code}")
    
    @task(10)  # Weight 10 - most common task
    def submit_event(self):
        """Submit security event to coordinator"""
        # Create event
        event_data = {
            'event_id': f'{self.device_id}-{self.sequence_number}',
            'device_id': self.device_id,
            'timestamp': time.time(),
            'event_type': 'network_connection',
            'source_process': 'chrome.exe',
            'target_entity': f'192.168.1.{self.sequence_number % 255}',
            'user_context': 'testuser',
            'network_destination': f'8.8.8.8:443',
            'metadata': {'test': True, 'load_test': True},
            'previous_event_hash': self.last_event_hash,
            'sequence_number': self.sequence_number
        }
        
        # Sign event
        event_json = json.dumps(event_data, sort_keys=True).encode('utf-8')
        event_hash = hashlib.sha3_512(event_json).hexdigest()
        signature = self.private_key.sign(event_hash.encode('utf-8'))
        
        signed_event = {
            'event': event_data,
            'signature': base64.b64encode(signature).decode('utf-8')
        }
        
        # Submit
        with self.client.post(
            "/api/v1/events",
            json=signed_event,
            headers=self.headers,
            catch_response=True,
            name="/api/v1/events"
        ) as response:
            if response.status_code == 200:
                self.events_submitted += 1
                self.sequence_number += 1
                self.last_event_hash = event_hash
                response.success()
            else:
                response.failure(f"Status: {response.status_code}")
    
    @task(3)  # Weight 3 - moderate frequency
    def get_correlations(self):
        """Query for compound anomalies"""
        with self.client.get(
            "/api/v1/correlations?time_window=300",
            headers=self.headers,
            catch_response=True,
            name="/api/v1/correlations"
        ) as response:
            if response.status_code == 200:
                response.success()
            else:
                response.failure(f"Status: {response.status_code}")
    
    @task(2)  # Weight 2 - less frequent
    def query_graph(self):
        """Query correlation graph"""
        with self.client.get(
            f"/api/v1/graph/query?query_type=neighbors&node_id={self.device_id}",
            headers=self.headers,
            catch_response=True,
            name="/api/v1/graph/query"
        ) as response:
            if response.status_code == 200:
                response.success()
            else:
                response.failure(f"Status: {response.status_code}")
    
    @task(1)  # Weight 1 - occasional
    def get_statistics(self):
        """Get system statistics"""
        with self.client.get(
            "/api/v1/statistics",
            headers=self.headers,
            catch_response=True,
            name="/api/v1/statistics"
        ) as response:
            if response.status_code == 200:
                response.success()
            else:
                response.failure(f"Status: {response.status_code}")


@events.test_stop.add_listener
def on_test_stop(environment, **kwargs):
    """Print summary when test stops"""
    print("\n" + "="*60)
    print("LOAD TEST SUMMARY")
    print("="*60)
    print(f"Total Users: {environment.runner.user_count}")
    print(f"Test Duration: {environment.runner.stats.total.run_time}s")
    
    # Print request stats
    stats = environment.runner.stats
    print(f"\nTotal Requests: {stats.total.num_requests}")
    print(f"Failed Requests: {stats.total.num_failures}")
    print(f"Success Rate: {(1 - stats.total.fail_ratio) * 100:.2f}%")
    print(f"RPS: {stats.total.total_rps:.2f}")
    print(f"Median Response Time: {stats.total.median_response_time}ms")
    print(f"95th Percentile: {stats.total.get_response_time_percentile(0.95)}ms")
    print(f"99th Percentile: {stats.total.get_response_time_percentile(0.99)}ms")
    print("="*60)


if __name__ == "__main__":
    import os
    os.system("locust -f locustfile.py --host=https://localhost:8443")
