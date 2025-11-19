"""
Federated Learning Demo
Complete end-to-end example of Byzantine-robust federated learning.
"""

import numpy as np
import torch
import torch.nn as nn
from pathlib import Path

from endpoint_agent.federated.coordinator import FederatedLearningCoordinator, ClientUpdate
from crypto.attestor import CryptographicEventAttestor
from audit.tamper_proof_logger import TamperProofLogger


def simulate_federated_round():
    """Simulate one federated learning round with Byzantine clients"""
    
    # Initialize components
    class SimpleModel(nn.Module):
        def __init__(self):
            super().__init__()
            self.fc = nn.Linear(10, 1)
        
        def forward(self, x):
            return self.fc(x)
    
    model = SimpleModel()
    
    attestor = CryptographicEventAttestor()
    logger = TamperProofLogger(Path("./data/demo_audit.db"), attestor)
    
    coordinator = FederatedLearningCoordinator(
        model=model,
        n_clients=50,
        n_byzantine_expected=5,
        gradient_dim=11,
        data_dir=Path("./data/demo"),
        logger=logger
    )
    
    print("="*60)
    print("FEDERATED LEARNING DEMO")
    print("="*60)
    print(f"Total clients: 50")
    print(f"Honest clients: 45")
    print(f"Byzantine clients: 5")
    print()
    
    # Simulate client updates
    client_updates = []
    
    # 45 honest clients
    for i in range(45):
        honest_gradient = np.random.randn(11) * 0.1
        
        update = ClientUpdate(
            client_id=f"honest-{i}",
            gradients=honest_gradient,
            round_number=1,
            timestamp=time.time(),
            signature=b"signature",
            reputation_score=1.0
        )
        
        client_updates.append(update)
        coordinator.reputation_manager.register_client(f"honest-{i}")
    
    # 5 Byzantine clients (poisoning attack)
    for i in range(5):
        poisoned_gradient = np.random.randn(11) * 10.0  # 10x larger
        
        update = ClientUpdate(
            client_id=f"byzantine-{i}",
            gradients=poisoned_gradient,
            round_number=1,
            timestamp=time.time(),
            signature=b"signature",
            reputation_score=1.0
        )
        
        client_updates.append(update)
        coordinator.reputation_manager.register_client(f"byzantine-{i}")
    
    print("Aggregating round 1...")
    
    # Execute federated round
    result = coordinator.aggregate_round(
        client_updates=client_updates,
        aggregation_method="multi_krum"
    )
    
    print()
    print("RESULTS:")
    print(f"  Participating clients: {len(result.participating_clients)}")
    print(f"  Selected clients: {len(result.selected_clients)}")
    print(f"  Rejected clients: {len(result.rejected_clients)}")
    print(f"  Duration: {result.duration:.2f}s")
    print()
    
    # Check how many Byzantine clients were rejected
    rejected_byzantine = [
        cid for cid in result.rejected_clients
        if cid.startswith("byzantine")
    ]
    
    print(f"✓ Rejected {len(rejected_byzantine)}/5 Byzantine clients")
    print(f"  Byzantine clients rejected: {rejected_byzantine}")
    print()
    
    # Show reputations
    print("TOP 5 REPUTATIONS:")
    top_clients = coordinator.reputation_manager.get_top_clients(5)
    for client in top_clients:
        print(f"  {client.client_id}: {client.reputation_score:.3f}")
    
    print()
    print("="*60)
    print("✓ DEMO COMPLETE")
    print("="*60)


if __name__ == "__main__":
    import time
    simulate_federated_round()
