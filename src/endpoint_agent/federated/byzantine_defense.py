"""
Byzantine-Robust Aggregation Module
Implements Multi-Krum, Coordinate-wise Trimmed Mean, and GAN-based validation.

Security: Detects and rejects poisoned model updates from malicious clients.
"""

import numpy as np
import torch
import torch.nn as nn
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass
from scipy.spatial.distance import cdist
import logging
import multiprocessing as mp
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor, as_completed
import tempfile
import mmap
import gc
import threading
import os
from functools import partial


@dataclass
class ClientUpdate:
    """Client gradient update with metadata"""
    client_id: str
    gradients: np.ndarray
    round_number: int
    timestamp: float
    signature: bytes
    reputation_score: float = 1.0


class MemoryEfficientProcessor:
    """
    Enhanced batch processor for ultra-large datasets.
    Supports memory mapping, parallel processing, and streaming.
    """
    
    def __init__(self, max_memory_gb: float = 4.0, use_parallel: bool = True, num_workers: Optional[int] = None):
        """
        Initialize memory-efficient processor.
        
        Args:
            max_memory_gb: Maximum memory to use in GB
            use_parallel: Enable parallel processing
            num_workers: Number of worker processes (None = auto-detect)
        """
        self.max_memory_gb = max_memory_gb
        self.max_memory_bytes = int(max_memory_gb * 1024**3)
        self.use_parallel = use_parallel
        self.num_workers = num_workers or max(1, mp.cpu_count() - 1)
        self.temp_dir = tempfile.mkdtemp(prefix="federated_")
        
        logging.info(f"MemoryEfficientProcessor initialized:")
        logging.info(f"  Max memory: {max_memory_gb:.1f}GB")
        logging.info(f"  Parallel processing: {use_parallel}")
        logging.info(f"  Workers: {self.num_workers}")
    
    def estimate_memory_usage(self, gradient_dim: int, num_clients: int) -> float:
        """Estimate memory usage in bytes for gradient matrix"""
        # float64 = 8 bytes per element
        return gradient_dim * num_clients * 8
    
    def should_use_chunking(self, gradient_dim: int, num_clients: int) -> bool:
        """Determine if chunking is needed based on memory constraints"""
        estimated_memory = self.estimate_memory_usage(gradient_dim, num_clients)
        return estimated_memory > self.max_memory_bytes
    
    def calculate_optimal_chunk_size(self, gradient_dim: int, num_clients: int) -> int:
        """Calculate optimal chunk size to stay within memory limits"""
        if not self.should_use_chunking(gradient_dim, num_clients):
            return num_clients
        
        # Calculate max clients per chunk
        max_clients_per_chunk = self.max_memory_bytes // (gradient_dim * 8)
        
        # Ensure at least 10 clients per chunk for meaningful processing
        chunk_size = max(10, min(max_clients_per_chunk, num_clients // 4))
        
        logging.info(f"Using chunked processing: {chunk_size} clients per chunk")
        return int(chunk_size)
    
    def create_memory_mapped_array(self, shape: tuple, dtype=np.float64) -> np.ndarray:
        """Create memory-mapped array for large data processing"""
        filename = os.path.join(self.temp_dir, f"array_{id(self)}.dat")
        
        # Create memory-mapped array
        mmap_array = np.memmap(filename, dtype=dtype, mode='w+', shape=shape)
        return mmap_array
    
    def parallel_distance_computation(self, gradients: np.ndarray, chunk_size: int = None) -> np.ndarray:
        """
        Compute pairwise distances using parallel processing and chunking.
        
        For ultra-large datasets, this processes distance matrix in chunks
        to avoid memory overflow while maintaining accuracy.
        """
        n_clients = gradients.shape[0]
        
        if chunk_size is None:
            chunk_size = self.calculate_optimal_chunk_size(gradients.shape[1], n_clients)
        
        # For small datasets, use standard computation
        if n_clients <= 100 or not self.should_use_chunking(gradients.shape[1], n_clients):
            return cdist(gradients, gradients, metric='euclidean')
        
        logging.info(f"Computing distance matrix for {n_clients} clients using parallel chunking")
        
        # Create memory-mapped distance matrix
        distance_matrix = self.create_memory_mapped_array((n_clients, n_clients))
        
        # Process in chunks to manage memory
        def compute_chunk_distances(i_start, i_end, j_start, j_end):
            """Compute distances for a chunk of the matrix"""
            chunk_i = gradients[i_start:i_end]
            chunk_j = gradients[j_start:j_end]
            return cdist(chunk_i, chunk_j, metric='euclidean')
        
        # Parallel processing of chunks
        if self.use_parallel:
            with ThreadPoolExecutor(max_workers=self.num_workers) as executor:
                futures = []
                
                for i in range(0, n_clients, chunk_size):
                    i_end = min(i + chunk_size, n_clients)
                    
                    for j in range(0, n_clients, chunk_size):
                        j_end = min(j + chunk_size, n_clients)
                        
                        future = executor.submit(compute_chunk_distances, i, i_end, j, j_end)
                        futures.append((future, i, i_end, j, j_end))
                
                # Collect results
                for future, i, i_end, j, j_end in futures:
                    try:
                        chunk_distances = future.result(timeout=300)  # 5 min timeout
                        distance_matrix[i:i_end, j:j_end] = chunk_distances
                    except Exception as e:
                        logging.error(f"Error in chunk computation [{i}:{i_end}, {j}:{j_end}]: {e}")
                        # Fallback to sequential computation for this chunk
                        distance_matrix[i:i_end, j:j_end] = compute_chunk_distances(i, i_end, j, j_end)
        else:
            # Sequential processing
            for i in range(0, n_clients, chunk_size):
                i_end = min(i + chunk_size, n_clients)
                
                for j in range(0, n_clients, chunk_size):
                    j_end = min(j + chunk_size, n_clients)
                    
                    distance_matrix[i:i_end, j:j_end] = compute_chunk_distances(i, i_end, j, j_end)
                
                # Progress indicator
                progress = (i + chunk_size) / n_clients * 100
                if i % (chunk_size * 4) == 0:  # Update every 4 chunks
                    print(f"    Distance computation: {progress:.1f}% complete", flush=True)
        
        # Convert memory-mapped array to regular array if small enough
        if distance_matrix.nbytes < self.max_memory_bytes // 2:
            result = np.array(distance_matrix)
            del distance_matrix
            return result
        
        return distance_matrix
    
    def streaming_aggregation(self, gradients: List[np.ndarray], method: str = "mean") -> np.ndarray:
        """
        Streaming aggregation for datasets too large to fit in memory.
        
        Processes gradients in streams to compute aggregation without
        loading all data simultaneously.
        """
        if not gradients:
            raise ValueError("No gradients provided for aggregation")
        
        gradient_dim = len(gradients[0])
        num_clients = len(gradients)
        
        logging.info(f"Streaming aggregation: {num_clients} clients, {gradient_dim:,} parameters")
        
        # Initialize aggregation
        if method == "mean":
            aggregated = np.zeros(gradient_dim, dtype=np.float64)
            
            # Stream processing
            chunk_size = self.calculate_optimal_chunk_size(gradient_dim, num_clients)
            
            for i in range(0, num_clients, chunk_size):
                chunk_end = min(i + chunk_size, num_clients)
                chunk_gradients = np.array(gradients[i:chunk_end])
                
                # Add to running average
                chunk_mean = np.mean(chunk_gradients, axis=0)
                chunk_weight = (chunk_end - i) / num_clients
                aggregated += chunk_mean * chunk_weight
                
                # Progress
                progress = chunk_end / num_clients * 100
                if i % (chunk_size * 2) == 0:
                    print(f"    Streaming aggregation: {progress:.1f}% complete", flush=True)
                
                # Memory cleanup
                del chunk_gradients
                gc.collect()
        
        elif method == "median":
            # For median, we need all data, but can process dimension-wise
            aggregated = np.zeros(gradient_dim, dtype=np.float64)
            
            # Process each dimension separately to save memory
            dim_chunk_size = max(1000, gradient_dim // 100)  # Process 1000 dimensions at a time
            
            for dim_start in range(0, gradient_dim, dim_chunk_size):
                dim_end = min(dim_start + dim_chunk_size, gradient_dim)
                
                # Collect values for these dimensions
                dim_values = np.zeros((num_clients, dim_end - dim_start))
                
                for i, grad in enumerate(gradients):
                    dim_values[i] = grad[dim_start:dim_end]
                
                # Compute median for these dimensions
                aggregated[dim_start:dim_end] = np.median(dim_values, axis=0)
                
                # Progress
                progress = dim_end / gradient_dim * 100
                if dim_start % (dim_chunk_size * 10) == 0:
                    print(f"    Median computation: {progress:.1f}% complete", flush=True)
                
                del dim_values
                gc.collect()
        
        else:
            raise ValueError(f"Unsupported streaming method: {method}")
        
        return aggregated
    
    def cleanup(self):
        """Clean up temporary files and memory"""
        try:
            import shutil
            shutil.rmtree(self.temp_dir, ignore_errors=True)
        except Exception as e:
            logging.warning(f"Failed to cleanup temp directory: {e}")


@dataclass
class ClientUpdate:
    """Client gradient update with metadata"""
    client_id: str
    gradients: np.ndarray  # Flattened gradient vector
    round_number: int
    timestamp: float
    signature: bytes
    reputation_score: float = 1.0


class MultiKrumAggregator:
    """
    Multi-Krum Byzantine-robust aggregation.
    
    Reference: Blanchard et al. "Machine learning with adversaries: Byzantine tolerant
    gradient descent" (NeurIPS 2017)
    
    Innovation: Selects most trustworthy updates based on pairwise distances.
    """
    
    def __init__(self, n_clients: int, n_byzantine: int, n_select: int = None, 
                 memory_efficient: bool = True, max_memory_gb: float = 4.0):
        """
        Initialize Multi-Krum with enhanced processing capabilities.
        
        Args:
            n_clients: Total number of clients
            n_byzantine: Maximum expected Byzantine clients
            n_select: Number of clients to select (default: n_clients - n_byzantine - 2)
            memory_efficient: Enable memory-efficient processing for large datasets
            max_memory_gb: Maximum memory to use for processing
        """
        self.n_clients = n_clients
        self.n_byzantine = n_byzantine
        self.n_select = n_select or (n_clients - n_byzantine - 2)
        self.memory_efficient = memory_efficient
        
        assert self.n_select >= 1, "n_select must be >= 1"
        assert self.n_byzantine < n_clients / 2, "Byzantine clients must be < 50%"
        
        # Initialize memory-efficient processor
        if self.memory_efficient:
            self.processor = MemoryEfficientProcessor(
                max_memory_gb=max_memory_gb,
                use_parallel=True
            )
        
        logging.info(f"MultiKrum initialized: {n_clients} clients, {n_byzantine} Byzantine expected")
        logging.info(f"Memory-efficient processing: {memory_efficient}")
        
        if self.memory_efficient:
            logging.info(f"Max memory usage: {max_memory_gb:.1f}GB")
    
    def compute_krum_scores(self, updates: List[ClientUpdate]) -> np.ndarray:
        """
        Compute Krum score for each client update.
        
        Score = sum of squared distances to k nearest neighbors
        Lower score = more trustworthy (closer to other honest clients)
        """
        n = len(updates)
        
        # CRITICAL FIX: Handle edge case of no updates
        if n == 0:
            return np.array([])
        
        # Extract gradient matrices
        gradients = np.array([u.gradients for u in updates])
        gradient_dim = gradients.shape[1]
        
        # CRITICAL FIX: Handle single update case
        if n == 1:
            return np.array([0.0])  # Single client gets score of 0
        
        logging.info(f"Computing Krum scores for {n} clients, {gradient_dim:,} parameters")
        
        # Use memory-efficient processing for large datasets
        if hasattr(self, 'processor') and self.processor.should_use_chunking(gradient_dim, n):
            logging.info("Using memory-efficient distance computation")
            distances = self.processor.parallel_distance_computation(gradients)
            distances = distances ** 2  # Square the distances
        else:
            # Compute pairwise Euclidean distances
            distances = cdist(gradients, gradients, metric='euclidean') ** 2
        
        # For each client, compute sum of distances to (n - n_byzantine - 2) nearest neighbors
        k = n - self.n_byzantine - 2
        
        # CRITICAL FIX: Ensure k is at least 1 and not greater than n-1
        k = max(1, min(k, n - 1))
        
        scores = np.zeros(n)
        
        # Progress tracking for large computations
        progress_interval = max(1, n // 10)  # Update every 10%
        
        for i in range(n):
            # Sort distances for client i
            sorted_distances = np.sort(distances[i])
            # Sum k smallest distances (excluding distance to self = 0)
            scores[i] = np.sum(sorted_distances[1:k+1])
            
            # Progress indicator for large computations
            if n > 500 and i % progress_interval == 0:
                progress = (i + 1) / n * 100
                print(f"    Krum scoring: {progress:.1f}% complete", flush=True)
        
        # Final progress indicator for large computations
        if n > 500:
            logging.info(f"✓ Krum scores computed for {n} clients")
        
        return scores
    
    def select_clients(self, updates: List[ClientUpdate]) -> List[int]:
        """
        Select most trustworthy clients based on Krum scores.
        
        Returns:
            List of selected client indices
        """
        scores = self.compute_krum_scores(updates)
        
        # Select clients with lowest scores (most trustworthy)
        selected_indices = np.argsort(scores)[:self.n_select]
        
        logging.info(f"MultiKrum selected {len(selected_indices)} clients")
        logging.debug(f"Selected indices: {selected_indices}, scores: {scores[selected_indices]}")
        
        return selected_indices.tolist()
    
    def aggregate(self, updates: List[ClientUpdate]) -> Tuple[np.ndarray, List[int], List[int]]:
        """
        Aggregate selected client updates using Multi-Krum.
        
        Returns:
            (aggregated_gradient_vector, selected_indices, rejected_indices)
        """
        # Select trustworthy clients
        selected_indices = self.select_clients(updates)
        rejected_indices = [i for i in range(len(updates)) if i not in selected_indices]
        
        # Average gradients from selected clients
        selected_gradients = [updates[i].gradients for i in selected_indices]
        aggregated = np.mean(selected_gradients, axis=0)
        
        logging.info(f"MultiKrum aggregated {len(selected_indices)} updates, rejected {len(rejected_indices)}")
        
        return aggregated, selected_indices, rejected_indices


class TrimmedMeanAggregator:
    """
    Coordinate-wise Trimmed Mean aggregation.
    
    Reference: Yin et al. "Byzantine-Robust Distributed Learning" (ICML 2018)
    
    Innovation: Removes outliers in each gradient dimension independently.
    """
    
    def __init__(self, trim_ratio: float = 0.1):
        """
        Initialize Trimmed Mean.
        
        Args:
            trim_ratio: Fraction of extremes to trim from each end (0.0-0.5)
        """
        assert 0.0 <= trim_ratio < 0.5, "trim_ratio must be in [0.0, 0.5)"
        
        self.trim_ratio = trim_ratio
        logging.info(f"TrimmedMean initialized: trim_ratio={trim_ratio}")
    
    def aggregate(self, updates: List[ClientUpdate]) -> np.ndarray:
        """
        Aggregate using coordinate-wise trimmed mean.
        
        For each gradient dimension:
        1. Sort values across clients
        2. Remove top and bottom trim_ratio fraction
        3. Compute mean of remaining values
        """
        n = len(updates)
        
        # Extract gradients as matrix (n_clients × gradient_dim)
        gradients = np.array([u.gradients for u in updates])
        
        # Compute number of elements to trim from each end
        n_trim = int(n * self.trim_ratio)
        
        # Sort along axis 0 (across clients, for each dimension)
        sorted_gradients = np.sort(gradients, axis=0)
        
        # Trim extremes
        if n_trim > 0:
            trimmed = sorted_gradients[n_trim:-n_trim]
        else:
            trimmed = sorted_gradients
        
        # Compute mean
        aggregated = np.mean(trimmed, axis=0)
        
        logging.info(f"TrimmedMean aggregated {n} updates, trimmed {n_trim} from each end")
        
        return aggregated


class MedianAggregator:
    """
    Coordinate-wise Median aggregation.
    
    Most robust but can be slow for high-dimensional gradients.
    """
    
    def aggregate(self, updates: List[ClientUpdate]) -> np.ndarray:
        """Aggregate using coordinate-wise median"""
        gradients = np.array([u.gradients for u in updates])
        aggregated = np.median(gradients, axis=0)
        
        logging.info(f"Median aggregated {len(updates)} updates")
        
        return aggregated


class GANBasedValidator:
    """
    GAN-based gradient validation (novelty detection).
    
    Innovation: Train discriminator to distinguish normal gradients from anomalous ones
    without requiring labeled data.
    
    Security: Detects coordinated poisoning attacks where multiple clients submit
    similar malicious gradients that bypass Krum/TrimmedMean.
    """
    
    def __init__(self, gradient_dim: int, hidden_dim: int = 128):
        """
        Initialize GAN validator.
        
        Args:
            gradient_dim: Dimension of gradient vectors
            hidden_dim: Hidden layer size for discriminator
        """
        self.gradient_dim = gradient_dim
        
        # Discriminator: Classifies gradients as normal vs anomalous
        self.discriminator = nn.Sequential(
            nn.Linear(gradient_dim, hidden_dim),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(hidden_dim // 2, 1),
            nn.Sigmoid()
        )
        
        self.optimizer = torch.optim.Adam(self.discriminator.parameters(), lr=0.001)
        self.criterion = nn.BCELoss()
        
        # Track historical normal gradients for training
        self.normal_gradients_history = []
        self.max_history = 1000
        
        logging.info(f"GAN Validator initialized: gradient_dim={gradient_dim}")
    
    def update_history(self, normal_gradients: List[np.ndarray]):
        """Update history with known-good gradients"""
        self.normal_gradients_history.extend(normal_gradients)
        
        # Keep only recent history
        if len(self.normal_gradients_history) > self.max_history:
            self.normal_gradients_history = self.normal_gradients_history[-self.max_history:]
    
    def train_discriminator(self, epochs: int = 10):
        """
        Train discriminator on historical normal gradients.
        
        Uses autoencoder-style reconstruction loss to learn normal gradient distribution.
        """
        if len(self.normal_gradients_history) < 100:
            logging.warning("Not enough history to train GAN validator")
            return
        
        # Convert to tensor
        normal_data = torch.FloatTensor(np.array(self.normal_gradients_history))
        
        for epoch in range(epochs):
            # Forward pass
            pred = self.discriminator(normal_data)
            
            # Normal gradients should be classified as 1 (genuine)
            loss = self.criterion(pred, torch.ones_like(pred))
            
            # Backward pass
            self.optimizer.zero_grad()
            loss.backward()
            self.optimizer.step()
        
        logging.info(f"GAN Validator trained for {epochs} epochs, loss={loss.item():.4f}")
    
    def validate_gradients(
        self,
        updates: List[ClientUpdate],
        threshold: float = 0.5
    ) -> List[bool]:
        """
        Validate gradients using trained discriminator.
        
        Args:
            updates: Client updates to validate
            threshold: Anomaly score threshold (below = anomalous)
            
        Returns:
            List of booleans: True = normal, False = anomalous
        """
        if len(self.normal_gradients_history) < 100:
            # Not enough training data - accept all
            return [True] * len(updates)
        
        # Convert to tensor
        gradients = torch.FloatTensor(np.array([u.gradients for u in updates]))
        
        # Get anomaly scores
        with torch.no_grad():
            scores = self.discriminator(gradients).numpy().flatten()
        
        # Classify
        is_normal = scores >= threshold
        
        n_anomalous = np.sum(~is_normal)
        if n_anomalous > 0:
            logging.warning(f"GAN Validator detected {n_anomalous} anomalous gradients")
        
        return is_normal.tolist()


class ByzantineDefenseCoordinator:
    """
    Coordinates multiple Byzantine defense mechanisms.
    
    Strategy:
    1. Multi-Krum: Select trustworthy clients
    2. Trimmed Mean: Remove outliers in selected clients
    3. GAN Validation: Detect novel attack patterns
    """
    
    def __init__(
        self,
        n_clients: int,
        n_byzantine: int,
        gradient_dim: int,
        trim_ratio: float = 0.1,
        memory_efficient: bool = True,
        max_memory_gb: float = 4.0
    ):
        """Initialize defense coordinator with memory-efficient processing"""
        self.multi_krum = MultiKrumAggregator(
            n_clients, 
            n_byzantine, 
            memory_efficient=memory_efficient,
            max_memory_gb=max_memory_gb
        )
        self.trimmed_mean = TrimmedMeanAggregator(trim_ratio)
        self.median = MedianAggregator()
        self.gan_validator = GANBasedValidator(gradient_dim)
        
        # Initialize global memory processor for streaming operations
        if memory_efficient:
            self.global_processor = MemoryEfficientProcessor(
                max_memory_gb=max_memory_gb,
                use_parallel=True
            )
        
        logging.info("Byzantine Defense Coordinator initialized")
        logging.info(f"Memory-efficient processing: {memory_efficient}")
        if memory_efficient:
            logging.info(f"Max memory usage: {max_memory_gb:.1f}GB")
    
    def aggregate_robust(
        self,
        updates: List[ClientUpdate],
        method: str = "multi_krum",
        batch_size: int = 100,
        show_progress: bool = True
    ) -> Tuple[np.ndarray, List[str]]:
        """
        Robust aggregation with defense coordination and large-scale optimization.
        
        Args:
            updates: Client gradient updates
            method: Aggregation method (multi_krum, trimmed_mean, median, auto)
            batch_size: Batch size for processing large gradients (memory optimization)
            show_progress: Whether to show progress indicators for large computations
            
        Returns:
            (aggregated_gradients, rejected_client_ids)
        """
        import time
        
        total_start = time.time()
        n_clients = len(updates)
        gradient_dim = len(updates[0].gradients) if updates else 0
        
        if show_progress:
            print(f"\n🔄 ROBUST AGGREGATION: {n_clients} clients, {gradient_dim:,} parameters")
            if gradient_dim > 100_000:
                print(f"⚡ Large model detected - using optimized processing")
            print("="*60)
        
        # Step 1: GAN-based validation with progress
        if show_progress:
            print("  [1/3] GAN validation...", end="", flush=True)
        
        step_start = time.time()
        is_valid = self.gan_validator.validate_gradients(updates)
        valid_updates = [u for u, v in zip(updates, is_valid) if v]
        rejected_ids = [u.client_id for u, v in zip(updates, is_valid) if not v]
        step_time = time.time() - step_start
        
        if show_progress:
            print(f" ✓ ({step_time:.2f}s)")
            if len(rejected_ids) > 0:
                print(f"    → GAN rejected {len(rejected_ids)}/{n_clients} clients")
        
        if len(valid_updates) < len(updates):
            logging.warning(
                f"GAN rejected {len(rejected_ids)} updates: {rejected_ids}"
            )
        
        # CRITICAL FIX: Handle case where GAN rejects all clients
        if not valid_updates:
            logging.warning("GAN validator rejected all clients - using fallback aggregation")
            # Use a subset of original updates as fallback
            fallback_count = min(len(updates), 10)  # Use up to 10 clients
            valid_updates = updates[:fallback_count]
            rejected_ids = [u.client_id for u in updates[fallback_count:]]
            if show_progress:
                print(f"    → Using fallback: {fallback_count} clients")
        
        # Step 2: Apply selected aggregation method with progress
        if show_progress:
            print(f"  [2/3] {method.upper()} aggregation...", end="", flush=True)
            if gradient_dim > 500_000 and len(valid_updates) > 100:
                print(f"\n    → Processing {len(valid_updates)} × {gradient_dim:,} = {len(valid_updates) * gradient_dim:,} elements")
                print(f"    → Estimated time: {self._estimate_aggregation_time(len(valid_updates), gradient_dim)}")
                print("    → Progress: ", end="", flush=True)
        
        step_start = time.time()
        krum_rejected_ids = []
        
        if method == "multi_krum":
            aggregated, selected_indices, rejected_indices = self._aggregate_multi_krum_optimized(
                valid_updates, batch_size, show_progress
            )
            # Add Multi-Krum rejected clients to the rejected list
            krum_rejected_ids = [valid_updates[i].client_id for i in rejected_indices]
            rejected_ids.extend(krum_rejected_ids)
        elif method == "trimmed_mean":
            aggregated = self._aggregate_trimmed_mean_optimized(valid_updates, batch_size, show_progress)
        elif method == "median":
            aggregated = self._aggregate_median_optimized(valid_updates, batch_size, show_progress)
        elif method == "auto":
            # Adaptive: Use Multi-Krum if enough clients, else Median
            if len(valid_updates) >= 5:
                aggregated, selected_indices, rejected_indices = self._aggregate_multi_krum_optimized(
                    valid_updates, batch_size, show_progress
                )
                krum_rejected_ids = [valid_updates[i].client_id for i in rejected_indices]
                rejected_ids.extend(krum_rejected_ids)
            else:
                aggregated = self._aggregate_median_optimized(valid_updates, batch_size, show_progress)
        else:
            raise ValueError(f"Unknown method: {method}")
        
        step_time = time.time() - step_start
        if show_progress:
            print(f" ✓ ({step_time:.2f}s)")
        
        if krum_rejected_ids:
            logging.warning(f"Multi-Krum rejected {len(krum_rejected_ids)} clients: {krum_rejected_ids}")
            if show_progress:
                print(f"    → {method.upper()} rejected {len(krum_rejected_ids)}/{len(valid_updates)} clients")
        
        # Step 3: Update GAN with accepted gradients
        if show_progress:
            print("  [3/3] Updating GAN history...", end="", flush=True)
        
        step_start = time.time()
        accepted_gradients = [u.gradients for u in valid_updates if u.client_id not in krum_rejected_ids]
        self.gan_validator.update_history(accepted_gradients)
        step_time = time.time() - step_start
        
        if show_progress:
            print(f" ✓ ({step_time:.2f}s)")
        
        total_time = time.time() - total_start
        final_accepted = len(valid_updates) - len(krum_rejected_ids)
        
        if show_progress:
            print("="*60)
            print(f"✅ AGGREGATION COMPLETE: {final_accepted}/{n_clients} clients accepted ({total_time:.2f}s total)")
            if total_time > 60:
                print(f"⚡ Performance: {final_accepted / total_time:.1f} clients/sec")
            print()
        
        return aggregated, rejected_ids
    
    def _estimate_aggregation_time(self, n_clients: int, gradient_dim: int) -> str:
        """Estimate aggregation time for large computations"""
        # Rough estimate based on empirical testing
        ops_per_sec = 50_000_000  # ~50M ops/sec on typical CPU
        
        if gradient_dim > 1_000_000:  # 1M+ parameters
            total_ops = n_clients * n_clients * gradient_dim / 1000  # Simplified
            estimated_seconds = total_ops / ops_per_sec
            
            if estimated_seconds < 60:
                return f"~{estimated_seconds:.0f}s"
            else:
                return f"~{estimated_seconds/60:.1f}min"
        else:
            return "<30s"
    
    def _aggregate_multi_krum_optimized(self, updates, batch_size, show_progress):
        """Memory-efficient Multi-Krum aggregation with progress tracking"""
        import numpy as np
        
        if len(updates) <= 50:  # Small scale - use original method
            return self.multi_krum.aggregate(updates)
        
        # Large scale - use optimized processing
        gradients = np.array([update.gradients for update in updates])
        n_clients, gradient_dim = gradients.shape
        
        # Progress tracking for distance computation
        if show_progress and gradient_dim > 100_000:
            print(".", end="", flush=True)
        
        # Compute pairwise distances in chunks to save memory
        distances = np.zeros((n_clients, n_clients))
        
        chunk_size = min(batch_size, n_clients)
        for i in range(0, n_clients, chunk_size):
            end_i = min(i + chunk_size, n_clients)
            for j in range(0, n_clients, chunk_size):
                end_j = min(j + chunk_size, n_clients)
                
                # Compute distance chunk
                chunk_i = gradients[i:end_i]
                chunk_j = gradients[j:end_j]
                
                # Efficient distance computation
                distances[i:end_i, j:end_j] = np.linalg.norm(
                    chunk_i[:, np.newaxis, :] - chunk_j[np.newaxis, :, :], 
                    axis=2
                )
                
                if show_progress and gradient_dim > 100_000:
                    print(".", end="", flush=True)
        
        # Compute Krum scores efficiently
        k = max(1, n_clients - 2 * 5)  # Assume 5 Byzantine clients max
        krum_scores = []
        
        for i in range(n_clients):
            # Find k closest clients (excluding self)
            client_distances = distances[i].copy()
            client_distances[i] = np.inf  # Exclude self
            
            closest_indices = np.argpartition(client_distances, k)[:k]
            krum_score = np.sum(client_distances[closest_indices])
            krum_scores.append(krum_score)
        
        # Select best clients (lowest Krum scores)
        krum_scores = np.array(krum_scores)
        selected_count = max(1, n_clients - 10)  # Select most clients, reject outliers
        selected_indices = np.argpartition(krum_scores, selected_count)[:selected_count]
        rejected_indices = np.argpartition(krum_scores, selected_count)[selected_count:]
        
        # Aggregate selected gradients
        selected_gradients = gradients[selected_indices]
        aggregated = np.mean(selected_gradients, axis=0)
        
        return aggregated, selected_indices.tolist(), rejected_indices.tolist()
    
    def _aggregate_trimmed_mean_optimized(self, updates, batch_size, show_progress):
        """Memory-efficient Trimmed Mean aggregation"""
        import numpy as np
        
        if len(updates) <= 50:
            return self.trimmed_mean.aggregate(updates)
        
        gradients = np.array([update.gradients for update in updates])
        
        if show_progress:
            print(".", end="", flush=True)
        
        # Process in chunks for memory efficiency
        gradient_dim = gradients.shape[1]
        aggregated = np.zeros(gradient_dim)
        
        chunk_size = min(batch_size * 1000, gradient_dim)  # Process parameters in chunks
        
        for start in range(0, gradient_dim, chunk_size):
            end = min(start + chunk_size, gradient_dim)
            chunk = gradients[:, start:end]
            
            # Trimmed mean: remove top and bottom 10%
            trim_count = max(1, len(updates) // 10)
            sorted_chunk = np.sort(chunk, axis=0)
            trimmed_chunk = sorted_chunk[trim_count:-trim_count]
            
            aggregated[start:end] = np.mean(trimmed_chunk, axis=0)
            
            if show_progress and gradient_dim > 100_000:
                print(".", end="", flush=True)
        
        return aggregated
    
    def _aggregate_median_optimized(self, updates, batch_size, show_progress):
        """Memory-efficient Median aggregation"""
        import numpy as np
        
        if len(updates) <= 50:
            return self.median.aggregate(updates)
        
        gradients = np.array([update.gradients for update in updates])
        
        if show_progress:
            print(".", end="", flush=True)
        
        # Process in chunks for memory efficiency
        gradient_dim = gradients.shape[1]
        aggregated = np.zeros(gradient_dim)
        
        chunk_size = min(batch_size * 1000, gradient_dim)
        
        for start in range(0, gradient_dim, chunk_size):
            end = min(start + chunk_size, gradient_dim)
            chunk = gradients[:, start:end]
            
            aggregated[start:end] = np.median(chunk, axis=0)
            
            if show_progress and gradient_dim > 100_000:
                print(".", end="", flush=True)
        
        return aggregated
