"""
Byzantine Attack Simulation Tests
Tests all Byzantine defense mechanisms against various attack strategies.
"""

import pytest
import numpy as np
from pathlib import Path
import tempfile

from endpoint_agent.federated.byzantine_defense import (
    MultiKrumAggregator,
    TrimmedMeanAggregator,
    GANBasedValidator,
    ByzantineDefenseCoordinator,
    ClientUpdate
)


class TestByzantineDefenses:
    """Test Byzantine-robust aggregation"""
    
    @pytest.fixture
    def honest_gradients(self):
        """Generate honest client gradients"""
        np.random.seed(42)
        # Honest gradients cluster around mean
        return [
            np.random.randn(100) * 0.1 + 1.0
            for _ in range(50)
        ]
    
    @pytest.fixture
    def poisoned_gradients(self):
        """Generate poisoned gradients (large magnitude attack)"""
        np.random.seed(42)
        # Poisoned gradients have very large values
        return [
            np.random.randn(100) * 100.0  # 100x larger
            for _ in range(10)
        ]
    
    def test_multi_krum_rejects_outliers(self, honest_gradients, poisoned_gradients):
        """Test Multi-Krum filters out poisoned gradients"""
        # Combine honest and poisoned
        all_gradients = honest_gradients + poisoned_gradients
        
        # Create client updates
        updates = [
            ClientUpdate(
                client_id=f"client-{i}",
                gradients=g,
                round_number=1,
                timestamp=0.0,
                signature=b"",
                reputation_score=1.0
            )
            for i, g in enumerate(all_gradients)
        ]
        
        # Run Multi-Krum
        krum = MultiKrumAggregator(
            n_clients=60,
            n_byzantine=10,
            n_select=48  # Select 48 out of 60
        )
        
        selected_indices = krum.select_clients(updates)
        
        # Verify poisoned clients were rejected
        # Poisoned clients are indices 50-59
        poisoned_indices = set(range(50, 60))
        selected_set = set(selected_indices)
        
        overlap = poisoned_indices & selected_set
        
        # Should reject most poisoned clients
        assert len(overlap) <= 2, f"Too many poisoned clients selected: {overlap}"
        
        print(f"\n✓ Multi-Krum rejected {10 - len(overlap)}/10 poisoned clients")
    
    def test_trimmed_mean_removes_extremes(self, honest_gradients, poisoned_gradients):
        """Test Trimmed Mean removes extreme values"""
        all_gradients = honest_gradients + poisoned_gradients
        
        updates = [
            ClientUpdate(
                client_id=f"client-{i}",
                gradients=g,
                round_number=1,
                timestamp=0.0,
                signature=b"",
                reputation_score=1.0
            )
            for i, g in enumerate(all_gradients)
        ]
        
        # Aggregate with Trimmed Mean
        trimmed_mean = TrimmedMeanAggregator(trim_ratio=0.2)
        aggregated = trimmed_mean.aggregate(updates)
        
        # Compute honest mean (ground truth)
        honest_mean = np.mean(honest_gradients, axis=0)
        
        # Aggregated should be close to honest mean
        distance = np.linalg.norm(aggregated - honest_mean)
        
        assert distance < 0.5, f"Aggregated too far from honest mean: {distance}"
        
        print(f"\n✓ Trimmed Mean distance from honest mean: {distance:.4f}")
    
    def test_gan_validator_detects_anomalies(self, honest_gradients):
        """Test GAN-based validator detects anomalous gradients"""
        # Train GAN on honest gradients
        gan = GANBasedValidator(gradient_dim=100)
        gan.update_history(honest_gradients)
        gan.train_discriminator(epochs=50)
        
        # Create test set with normal and anomalous gradients
        normal_test = [np.random.randn(100) * 0.1 + 1.0 for _ in range(10)]
        anomalous_test = [np.random.randn(100) * 50.0 for _ in range(10)]  # Very different
        
        test_updates = [
            ClientUpdate(
                client_id=f"test-{i}",
                gradients=g,
                round_number=1,
                timestamp=0.0,
                signature=b"",
                reputation_score=1.0
            )
            for i, g in enumerate(normal_test + anomalous_test)
        ]
        
        # Validate
        is_valid = gan.validate_gradients(test_updates, threshold=0.5)
        
        # Check results
        normal_accepted = sum(is_valid[:10])
        anomalous_accepted = sum(is_valid[10:])
        
        print(f"\n✓ GAN Validator:")
        print(f"  Normal accepted: {normal_accepted}/10")
        print(f"  Anomalous accepted: {anomalous_accepted}/10")
        
        # Most normal should be accepted
        assert normal_accepted >= 7, "Too many false negatives"
        
        # Most anomalous should be rejected
        assert anomalous_accepted <= 3, "Too many false positives"
    
    def test_coordinated_attack_defense(self):
        """Test defense against coordinated poisoning attack"""
        np.random.seed(42)
        
        # 40 honest clients
        honest = [np.random.randn(50) * 0.1 + 1.0 for _ in range(40)]
        
        # 20 coordinated attackers (same poisoned gradient)
        poisoned_gradient = np.random.randn(50) * 10.0
        coordinated = [poisoned_gradient.copy() for _ in range(20)]
        
        all_gradients = honest + coordinated
        
        updates = [
            ClientUpdate(
                client_id=f"client-{i}",
                gradients=g,
                round_number=1,
                timestamp=0.0,
                signature=b"",
                reputation_score=1.0
            )
            for i, g in enumerate(all_gradients)
        ]
        
        # Use defense coordinator
        coordinator = ByzantineDefenseCoordinator(
            n_clients=60,
            n_byzantine=20,
            gradient_dim=50
        )
        
        # Aggregate with auto method
        aggregated, rejected_ids = coordinator.aggregate_robust(
            updates,
            method="auto"
        )
        
        print(f"\n✓ Coordinated Attack Defense:")
        print(f"  Rejected {len(rejected_ids)}/60 clients")
        
        # Should reject most coordinated attackers
        assert len(rejected_ids) >= 10, "Did not reject enough attackers"


class TestSecureAggregation:
    """Test secure aggregation with homomorphic encryption"""
    
    def test_paillier_aggregation(self):
        """Test Paillier homomorphic encryption"""
        from endpoint_agent.federated.secure_aggregation import SecureAggregationProtocol
        
        # Initialize protocol
        protocol = SecureAggregationProtocol(key_size=2048)
        
        # Client gradients
        gradients_1 = np.array([1.0, 2.0, 3.0])
        gradients_2 = np.array([4.0, 5.0, 6.0])
        gradients_3 = np.array([7.0, 8.0, 9.0])
        
        # Encrypt
        enc_1 = protocol.encrypt_gradients(gradients_1, "client-1", 1)
        enc_2 = protocol.encrypt_gradients(gradients_2, "client-2", 1)
        enc_3 = protocol.encrypt_gradients(gradients_3, "client-3", 1)
        
        # Aggregate encrypted
        result = protocol.aggregate_encrypted([enc_1, enc_2, enc_3])
        
        # Expected: mean of 3 gradients
        expected = np.mean([gradients_1, gradients_2, gradients_3], axis=0)
        
        # Check accuracy (allow small error due to quantization)
        assert np.allclose(result, expected, atol=1e-4)
        
        print(f"\n✓ Secure Aggregation:")
        print(f"  Expected: {expected}")
        print(f"  Got: {result}")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
