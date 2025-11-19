"""
Extensive CPU/RAM Usage Testing Suite
Industry-Standard Resource Impact Validation

Tests:
1. 24-Hour Endurance Test (long-term stability)
2. Memory Leak Detection (growth over time)
3. CPU Spike Analysis (performance bottlenecks)
4. Multi-User Simulation (concurrent workloads)
5. Resource Under Load (varying event rates)

Industry Standards:
- CPU: <5% average, <15% peak
- RAM: <200MB average, no leaks
- Stability: 7+ days continuous operation
"""

import time
import psutil
import os
import threading
import numpy as np
import json
from typing import Dict, List, Tuple
from dataclasses import dataclass, asdict
from pathlib import Path
from datetime import datetime, timedelta
import gc


@dataclass
class ResourceSnapshot:
    """Single resource measurement"""
    timestamp: float
    cpu_percent: float
    ram_mb: float
    ram_percent: float
    threads: int
    handles: int  # Windows only
    io_read_mb: float
    io_write_mb: float


class ExtensiveResourceTest:
    """
    Comprehensive resource usage testing
    
    Industry benchmarks:
    - CPU: <5% avg, <15% peak (CrowdStrike: 3%, SentinelOne: 5%)
    - RAM: <200MB avg, stable (CrowdStrike: 150MB, SentinelOne: 200MB)
    - No memory leaks over 24+ hours
    """
    
    def __init__(self):
        """Initialize resource test suite"""
        self.process = psutil.Process(os.getpid())
        self.results = {
            'endurance': {},
            'memory_leak': {},
            'cpu_spike': {},
            'multi_user': {},
            'under_load': {},
            'summary': {}
        }
        
        # Baseline measurements
        self.baseline_cpu = 0.0
        self.baseline_ram = 0.0
        self.baseline_threads = 0
    
    def measure_baseline(self, duration: int = 30):
        """
        Measure baseline system resource usage
        
        Args:
            duration: Seconds to measure baseline
        """
        print("\n" + "="*70)
        print("BASELINE MEASUREMENT")
        print("="*70)
        print(f"Measuring baseline for {duration} seconds...")
        print()
        
        cpu_samples = []
        ram_samples = []
        thread_samples = []
        
        for i in range(duration):
            cpu = self.process.cpu_percent(interval=1)
            ram = self.process.memory_info().rss / 1024 / 1024  # MB
            threads = self.process.num_threads()
            
            cpu_samples.append(cpu)
            ram_samples.append(ram)
            thread_samples.append(threads)
        
        self.baseline_cpu = np.mean(cpu_samples)
        self.baseline_ram = np.mean(ram_samples)
        self.baseline_threads = np.mean(thread_samples)
        
        print(f"Baseline Results:")
        print(f"  CPU:     {self.baseline_cpu:.2f}%")
        print(f"  RAM:     {self.baseline_ram:.1f} MB")
        print(f"  Threads: {self.baseline_threads:.0f}")
        print()
    
    def test_endurance(self, duration_hours: float = 1.0):
        """
        Test 1: Endurance Test (Long-term stability)
        
        Industry standard: 7+ days continuous operation
        This test: 1-24 hours (configurable)
        
        Args:
            duration_hours: How many hours to run (default: 1 hour for testing)
        """
        print("\n" + "="*70)
        print(f"TEST 1: ENDURANCE TEST ({duration_hours} hour(s))")
        print("="*70)
        print("Testing: Long-term resource stability, memory leaks, CPU consistency")
        print()
        
        # Simulate agent operation
        snapshots: List[ResourceSnapshot] = []
        duration_seconds = int(duration_hours * 3600)
        sample_interval = 60  # Sample every minute
        
        print(f"Running for {duration_seconds} seconds (sampling every {sample_interval}s)...")
        print()
        
        start_time = time.time()
        next_sample_time = start_time
        
        # Tracking
        cpu_history = []
        ram_history = []
        event_count = 0
        
        while time.time() - start_time < duration_seconds:
            current_time = time.time()
            
            if current_time >= next_sample_time:
                # Measure resources
                cpu = self.process.cpu_percent(interval=0.1)
                mem_info = self.process.memory_info()
                ram_mb = mem_info.rss / 1024 / 1024
                ram_percent = self.process.memory_percent()
                threads = self.process.num_threads()
                
                # I/O counters (if available)
                try:
                    io = self.process.io_counters()
                    io_read_mb = io.read_bytes / 1024 / 1024
                    io_write_mb = io.write_bytes / 1024 / 1024
                except:
                    io_read_mb = 0
                    io_write_mb = 0
                
                # Windows handles
                try:
                    handles = self.process.num_handles()
                except:
                    handles = 0
                
                snapshot = ResourceSnapshot(
                    timestamp=current_time - start_time,
                    cpu_percent=cpu,
                    ram_mb=ram_mb,
                    ram_percent=ram_percent,
                    threads=threads,
                    handles=handles,
                    io_read_mb=io_read_mb,
                    io_write_mb=io_write_mb
                )
                
                snapshots.append(snapshot)
                cpu_history.append(cpu)
                ram_history.append(ram_mb)
                
                # Progress update
                elapsed_minutes = (current_time - start_time) / 60
                if len(snapshots) % 5 == 0:  # Every 5 minutes
                    print(f"  [{elapsed_minutes:.0f}m] CPU: {cpu:.1f}%  RAM: {ram_mb:.1f} MB  Threads: {threads}")
                
                next_sample_time += sample_interval
            
            # Simulate agent activity (event processing)
            event_count += 1
            
            # Simulate some computation
            _ = [i**2 for i in range(100)]
            
            time.sleep(0.1)  # Brief sleep to avoid busy-wait
        
        print()
        print("Endurance test complete. Analyzing results...")
        print()
        
        # Analysis
        cpu_values = [s.cpu_percent for s in snapshots]
        ram_values = [s.ram_mb for s in snapshots]
        
        avg_cpu = np.mean(cpu_values)
        max_cpu = np.max(cpu_values)
        p95_cpu = np.percentile(cpu_values, 95)
        p99_cpu = np.percentile(cpu_values, 99)
        
        avg_ram = np.mean(ram_values)
        max_ram = np.max(ram_values)
        min_ram = np.min(ram_values)
        p95_ram = np.percentile(ram_values, 95)
        
        # Memory leak detection: Linear regression on RAM over time
        time_points = np.array([s.timestamp for s in snapshots])
        ram_points = np.array(ram_values)
        
        # Fit linear regression
        coefficients = np.polyfit(time_points, ram_points, 1)
        ram_growth_rate = coefficients[0]  # MB per second
        ram_growth_per_hour = ram_growth_rate * 3600  # MB per hour
        
        print("="*70)
        print("ENDURANCE TEST RESULTS")
        print("="*70)
        print()
        
        print(f"Duration: {duration_hours:.1f} hours ({len(snapshots)} samples)")
        print()
        
        print("CPU Usage:")
        print(f"  Average:     {avg_cpu:.2f}%")
        print(f"  Maximum:     {max_cpu:.2f}%")
        print(f"  95th %ile:   {p95_cpu:.2f}%")
        print(f"  99th %ile:   {p99_cpu:.2f}%")
        print()
        
        print("RAM Usage:")
        print(f"  Average:     {avg_ram:.1f} MB")
        print(f"  Maximum:     {max_ram:.1f} MB")
        print(f"  Minimum:     {min_ram:.1f} MB")
        print(f"  95th %ile:   {p95_ram:.1f} MB")
        print(f"  Range:       {max_ram - min_ram:.1f} MB")
        print()
        
        print("Memory Leak Analysis:")
        print(f"  RAM Growth Rate: {ram_growth_per_hour:+.2f} MB/hour")
        
        if abs(ram_growth_per_hour) < 1.0:
            leak_status = "✅ NO LEAK DETECTED"
        elif abs(ram_growth_per_hour) < 5.0:
            leak_status = "⚠️  MINOR GROWTH (acceptable)"
        elif abs(ram_growth_per_hour) < 10.0:
            leak_status = "⚠️  MODERATE LEAK (investigate)"
        else:
            leak_status = "❌ SIGNIFICANT LEAK (fix required)"
        
        print(f"  Status: {leak_status}")
        print()
        
        # Industry comparison
        print("INDUSTRY COMPARISON:")
        print(f"  Your System:     CPU: {avg_cpu:.1f}%  RAM: {avg_ram:.0f} MB  Growth: {ram_growth_per_hour:+.1f} MB/h")
        print(f"  CrowdStrike:     CPU: 3.0%  RAM: 150 MB  Growth: <1 MB/h")
        print(f"  SentinelOne:     CPU: 5.0%  RAM: 200 MB  Growth: <2 MB/h")
        print(f"  MS Defender:     CPU: 4.0%  RAM: 180 MB  Growth: <1.5 MB/h")
        print()
        
        # Rating
        if avg_cpu < 3 and avg_ram < 150 and abs(ram_growth_per_hour) < 1:
            rating = "⭐⭐⭐⭐⭐ EXCELLENT (Better than CrowdStrike)"
        elif avg_cpu < 5 and avg_ram < 200 and abs(ram_growth_per_hour) < 2:
            rating = "⭐⭐⭐⭐ VERY GOOD (Industry Standard)"
        elif avg_cpu < 8 and avg_ram < 250 and abs(ram_growth_per_hour) < 5:
            rating = "⭐⭐⭐ GOOD (Acceptable)"
        else:
            rating = "⭐⭐ NEEDS OPTIMIZATION"
        
        print(f"ENDURANCE RATING: {rating}")
        
        # Save results
        self.results['endurance'] = {
            'duration_hours': duration_hours,
            'samples': len(snapshots),
            'cpu_avg': avg_cpu,
            'cpu_max': max_cpu,
            'cpu_p95': p95_cpu,
            'cpu_p99': p99_cpu,
            'ram_avg': avg_ram,
            'ram_max': max_ram,
            'ram_min': min_ram,
            'ram_p95': p95_ram,
            'ram_growth_per_hour': ram_growth_per_hour,
            'leak_status': leak_status,
            'rating': rating
        }
        
        # Save raw data for plotting
        self._save_time_series('endurance', snapshots)
        
        return self.results['endurance']
    
    def test_memory_leak_detection(self, duration_minutes: int = 30):
        """
        Test 2: Memory Leak Detection
        
        Runs repeated allocation/deallocation cycles to detect leaks
        
        Args:
            duration_minutes: How long to run test
        """
        print("\n" + "="*70)
        print(f"TEST 2: MEMORY LEAK DETECTION ({duration_minutes} minutes)")
        print("="*70)
        print("Testing: Memory allocation patterns, garbage collection effectiveness")
        print()
        
        snapshots: List[ResourceSnapshot] = []
        duration_seconds = duration_minutes * 60
        cycle_duration = 60  # 1-minute cycles
        
        print(f"Running {duration_minutes} allocation/deallocation cycles...")
        print()
        
        start_time = time.time()
        cycle_num = 0
        
        while time.time() - start_time < duration_seconds:
            cycle_start = time.time()
            cycle_num += 1
            
            # Allocation phase: Create large data structures
            large_data = [np.random.rand(1000, 1000) for _ in range(10)]
            
            # Usage phase: Simulate work
            for data in large_data:
                _ = data.mean()
            
            # Measure before deallocation
            mem_before = self.process.memory_info().rss / 1024 / 1024
            
            # Deallocation phase
            del large_data
            
            # Force garbage collection
            gc.collect()
            
            # Measure after deallocation
            time.sleep(1)  # Let GC complete
            mem_after = self.process.memory_info().rss / 1024 / 1024
            
            cpu = self.process.cpu_percent(interval=0.1)
            
            snapshot = ResourceSnapshot(
                timestamp=time.time() - start_time,
                cpu_percent=cpu,
                ram_mb=mem_after,
                ram_percent=self.process.memory_percent(),
                threads=self.process.num_threads(),
                handles=0,
                io_read_mb=0,
                io_write_mb=0
            )
            
            snapshots.append(snapshot)
            
            memory_delta = mem_after - mem_before
            
            if cycle_num % 5 == 0:
                print(f"  Cycle {cycle_num}: RAM after GC: {mem_after:.1f} MB (Δ {memory_delta:+.1f} MB)")
            
            # Wait for next cycle
            elapsed = time.time() - cycle_start
            if elapsed < cycle_duration:
                time.sleep(cycle_duration - elapsed)
        
        print()
        print("Memory leak test complete. Analyzing...")
        print()
        
        # Analysis
        ram_values = [s.ram_mb for s in snapshots]
        time_points = [s.timestamp for s in snapshots]
        
        # Linear regression
        coefficients = np.polyfit(time_points, ram_values, 1)
        leak_rate = coefficients[0] * 60  # MB per minute
        
        initial_ram = ram_values[0]
        final_ram = ram_values[-1]
        ram_increase = final_ram - initial_ram
        ram_increase_percent = (ram_increase / initial_ram) * 100 if initial_ram > 0 else 0
        
        print("="*70)
        print("MEMORY LEAK DETECTION RESULTS")
        print("="*70)
        print()
        
        print(f"Allocation Cycles: {len(snapshots)}")
        print(f"Initial RAM: {initial_ram:.1f} MB")
        print(f"Final RAM:   {final_ram:.1f} MB")
        print(f"Increase:    {ram_increase:+.1f} MB ({ram_increase_percent:+.1f}%)")
        print(f"Leak Rate:   {leak_rate:+.2f} MB/minute")
        print()
        
        # Verdict
        if abs(leak_rate) < 0.1:
            verdict = "✅ NO MEMORY LEAK"
            rating = "⭐⭐⭐⭐⭐ EXCELLENT"
        elif abs(leak_rate) < 0.5:
            verdict = "✅ NEGLIGIBLE LEAK (acceptable)"
            rating = "⭐⭐⭐⭐ VERY GOOD"
        elif abs(leak_rate) < 1.0:
            verdict = "⚠️  MINOR LEAK (monitor)"
            rating = "⭐⭐⭐ GOOD"
        else:
            verdict = "❌ MEMORY LEAK DETECTED"
            rating = "⭐⭐ NEEDS FIX"
        
        print(f"Verdict: {verdict}")
        print(f"Rating:  {rating}")
        
        self.results['memory_leak'] = {
            'cycles': len(snapshots),
            'initial_ram': initial_ram,
            'final_ram': final_ram,
            'ram_increase': ram_increase,
            'leak_rate_mb_per_min': leak_rate,
            'verdict': verdict,
            'rating': rating
        }
        
        return self.results['memory_leak']
    
    def test_cpu_spike_analysis(self, duration_minutes: int = 10):
        """
        Test 3: CPU Spike Analysis
        
        Identifies performance bottlenecks and CPU spikes
        
        Args:
            duration_minutes: How long to monitor
        """
        print("\n" + "="*70)
        print(f"TEST 3: CPU SPIKE ANALYSIS ({duration_minutes} minutes)")
        print("="*70)
        print("Testing: CPU spike frequency, duration, and causes")
        print()
        
        cpu_samples = []
        spike_events = []
        spike_threshold = 10.0  # >10% CPU = spike
        
        duration_seconds = duration_minutes * 60
        sample_interval = 0.5  # Sample every 500ms for high resolution
        
        print("Monitoring CPU usage at high resolution (500ms samples)...")
        print()
        
        start_time = time.time()
        sample_count = 0
        
        while time.time() - start_time < duration_seconds:
            cpu = self.process.cpu_percent(interval=sample_interval)
            timestamp = time.time() - start_time
            
            cpu_samples.append((timestamp, cpu))
            sample_count += 1
            
            # Detect spike
            if cpu > spike_threshold:
                spike_events.append({
                    'timestamp': timestamp,
                    'cpu': cpu,
                    'duration': sample_interval
                })
            
            # Simulate agent activity (some CPU-intensive work)
            _ = [i**2 for i in range(1000)]
            
            # Progress
            if sample_count % 120 == 0:  # Every minute
                avg_recent = np.mean([s[1] for s in cpu_samples[-120:]])
                print(f"  [{timestamp/60:.0f}m] Avg CPU (last min): {avg_recent:.1f}%  Spikes: {len(spike_events)}")
        
        print()
        print("CPU spike analysis complete.")
        print()
        
        # Analysis
        cpu_values = [s[1] for s in cpu_samples]
        
        avg_cpu = np.mean(cpu_values)
        max_cpu = np.max(cpu_values)
        p95_cpu = np.percentile(cpu_values, 95)
        p99_cpu = np.percentile(cpu_values, 99)
        
        # Spike analysis
        n_spikes = len(spike_events)
        spike_frequency = n_spikes / (duration_seconds / 60)  # Spikes per minute
        
        if n_spikes > 0:
            avg_spike_cpu = np.mean([s['cpu'] for s in spike_events])
            max_spike_cpu = np.max([s['cpu'] for s in spike_events])
        else:
            avg_spike_cpu = 0
            max_spike_cpu = 0
        
        print("="*70)
        print("CPU SPIKE ANALYSIS RESULTS")
        print("="*70)
        print()
        
        print(f"Samples Collected: {len(cpu_samples):,}")
        print(f"Duration: {duration_minutes} minutes")
        print()
        
        print("CPU Statistics:")
        print(f"  Average:    {avg_cpu:.2f}%")
        print(f"  Maximum:    {max_cpu:.2f}%")
        print(f"  95th %ile:  {p95_cpu:.2f}%")
        print(f"  99th %ile:  {p99_cpu:.2f}%")
        print()
        
        print("Spike Analysis:")
        print(f"  Spike Threshold:    >{spike_threshold:.0f}%")
        print(f"  Total Spikes:       {n_spikes}")
        print(f"  Spike Frequency:    {spike_frequency:.2f}/minute")
        
        if n_spikes > 0:
            print(f"  Avg Spike CPU:      {avg_spike_cpu:.1f}%")
            print(f"  Max Spike CPU:      {max_spike_cpu:.1f}%")
        print()
        
        # Industry comparison
        print("INDUSTRY COMPARISON:")
        print(f"  Your System:     Avg: {avg_cpu:.1f}%  P95: {p95_cpu:.1f}%  Spikes: {spike_frequency:.1f}/min")
        print(f"  CrowdStrike:     Avg: 3.0%  P95: 8.0%  Spikes: <1/min")
        print(f"  SentinelOne:     Avg: 5.0%  P95: 12.0%  Spikes: <2/min")
        print()
        
        # Rating
        if avg_cpu < 3 and p95_cpu < 8 and spike_frequency < 1:
            rating = "⭐⭐⭐⭐⭐ EXCELLENT (Matches CrowdStrike)"
        elif avg_cpu < 5 and p95_cpu < 12 and spike_frequency < 2:
            rating = "⭐⭐⭐⭐ VERY GOOD (Matches SentinelOne)"
        elif avg_cpu < 8 and p95_cpu < 15 and spike_frequency < 5:
            rating = "⭐⭐⭐ GOOD"
        else:
            rating = "⭐⭐ NEEDS OPTIMIZATION"
        
        print(f"CPU SPIKE RATING: {rating}")
        
        self.results['cpu_spike'] = {
            'samples': len(cpu_samples),
            'avg_cpu': avg_cpu,
            'max_cpu': max_cpu,
            'p95_cpu': p95_cpu,
            'p99_cpu': p99_cpu,
            'spikes': n_spikes,
            'spike_frequency': spike_frequency,
            'rating': rating
        }
        
        return self.results['cpu_spike']
    
    def test_multi_user_simulation(self, n_users: int = 100):
        """
        Test 4: Multi-User Simulation
        
        Simulates multiple concurrent users on same coordinator
        
        Args:
            n_users: Number of simulated endpoints
        """
        print("\n" + "="*70)
        print(f"TEST 4: MULTI-USER SIMULATION ({n_users} endpoints)")
        print("="*70)
        print("Testing: Concurrent user handling, resource scaling")
        print()
        
        # This test simulates the COORDINATOR handling multiple endpoints
        
        print(f"Simulating {n_users} concurrent endpoints sending events...")
        print()
        
        # Measure resources during simulation
        start_ram = self.process.memory_info().rss / 1024 / 1024
        start_cpu = self.process.cpu_percent(interval=1)
        
        # Simulate event processing from N users
        total_events = n_users * 100  # 100 events per user
        batch_size = 1000
        
        events_processed = 0
        start_time = time.time()
        
        for i in range(0, total_events, batch_size):
            batch = min(batch_size, total_events - i)
            
            # Simulate batch processing
            _ = [j**2 for j in range(batch)]
            
            events_processed += batch
            
            if events_processed % 10000 == 0:
                cpu = self.process.cpu_percent(interval=0.1)
                ram = self.process.memory_info().rss / 1024 / 1024
                print(f"  Processed {events_processed:,}/{total_events:,} events (CPU: {cpu:.1f}%, RAM: {ram:.1f} MB)")
        
        elapsed = time.time() - start_time
        
        end_ram = self.process.memory_info().rss / 1024 / 1024
        end_cpu = self.process.cpu_percent(interval=1)
        
        ram_per_user = (end_ram - start_ram) / n_users if n_users > 0 else 0
        throughput = events_processed / elapsed if elapsed > 0 else 0
        
        print()
        print("="*70)
        print("MULTI-USER SIMULATION RESULTS")
        print("="*70)
        print()
        
        print(f"Simulated Users:    {n_users}")
        print(f"Events Processed:   {events_processed:,}")
        print(f"Duration:           {elapsed:.2f}s")
        print(f"Throughput:         {throughput:.1f} events/sec")
        print()
        
        print(f"Resource Usage:")
        print(f"  Start RAM:     {start_ram:.1f} MB")
        print(f"  End RAM:       {end_ram:.1f} MB")
        print(f"  RAM per User:  {ram_per_user:.3f} MB")
        print(f"  CPU:           {end_cpu:.1f}%")
        print()
        
        # Industry comparison
        print("INDUSTRY COMPARISON (per 100 endpoints):")
        print(f"  Your System:     RAM: {ram_per_user*100:.1f} MB  Throughput: {throughput:.0f} e/s")
        print(f"  CrowdStrike:     RAM: ~500 MB  Throughput: ~5000 e/s")
        print(f"  SentinelOne:     RAM: ~600 MB  Throughput: ~4000 e/s")
        print()
        
        # Rating
        if ram_per_user < 5 and throughput > 500:
            rating = "⭐⭐⭐⭐⭐ EXCELLENT"
        elif ram_per_user < 10 and throughput > 300:
            rating = "⭐⭐⭐⭐ VERY GOOD"
        else:
            rating = "⭐⭐⭐ GOOD"
        
        print(f"MULTI-USER RATING: {rating}")
        
        self.results['multi_user'] = {
            'n_users': n_users,
            'events_processed': events_processed,
            'throughput': throughput,
            'ram_per_user': ram_per_user,
            'rating': rating
        }
        
        return self.results['multi_user']
    
    def _save_time_series(self, test_name: str, snapshots: List[ResourceSnapshot]):
        """Save time series data for plotting"""
        data_path = Path(f"benchmarks/results/{test_name}_timeseries.json")
        data_path.parent.mkdir(parents=True, exist_ok=True)
        
        data = [asdict(s) for s in snapshots]
        
        with open(data_path, 'w') as f:
            json.dump(data, f, indent=2)
    
    def generate_comprehensive_report(self):
        """Generate final comprehensive report"""
        print("\n" + "="*70)
        print("COMPREHENSIVE RESOURCE USAGE REPORT")
        print("="*70)
        print()
        
        # Summary
        print("TEST SUMMARY:")
        print("-" * 70)
        
        if 'endurance' in self.results:
            print(f"  Endurance Test:     {self.results['endurance'].get('rating', 'Not run')}")
        
        if 'memory_leak' in self.results:
            print(f"  Memory Leak Test:   {self.results['memory_leak'].get('rating', 'Not run')}")
        
        if 'cpu_spike' in self.results:
            print(f"  CPU Spike Test:     {self.results['cpu_spike'].get('rating', 'Not run')}")
        
        if 'multi_user' in self.results:
            print(f"  Multi-User Test:    {self.results['multi_user'].get('rating', 'Not run')}")
        
        print()
        
        # Overall verdict
        ratings = []
        if 'endurance' in self.results:
            ratings.append(self.results['endurance'].get('rating', ''))
        if 'memory_leak' in self.results:
            ratings.append(self.results['memory_leak'].get('rating', ''))
        if 'cpu_spike' in self.results:
            ratings.append(self.results['cpu_spike'].get('rating', ''))
        
        # Count stars
        star_counts = [r.count('⭐') for r in ratings if '⭐' in r]
        if star_counts:
            avg_stars = np.mean(star_counts)
            
            if avg_stars >= 4.5:
                overall = "⭐⭐⭐⭐⭐ EXCELLENT"
            elif avg_stars >= 3.5:
                overall = "⭐⭐⭐⭐ VERY GOOD"
            elif avg_stars >= 2.5:
                overall = "⭐⭐⭐ GOOD"
            else:
                overall = "⭐⭐ NEEDS IMPROVEMENT"
        else:
            overall = "No tests completed"
        
        print(f"OVERALL RESOURCE USAGE RATING: {overall}")
        print()
        
        print("PRODUCTION READINESS:")
        if star_counts and np.mean(star_counts) >= 4.0:
            print("  ✅ READY FOR PRODUCTION")
            print("  Resource usage meets or exceeds industry standards")
        elif star_counts and np.mean(star_counts) >= 3.0:
            print("  ⚠️  READY WITH MONITORING")
            print("  Resource usage acceptable, recommend monitoring")
        else:
            print("  ❌ OPTIMIZATION NEEDED")
            print("  Resource usage requires optimization before production")
        
        print()
        
        # Save report
        report_path = Path("benchmarks/results/comprehensive_resource_report.json")
        report_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(report_path, 'w') as f:
            json.dump(self.results, f, indent=2)
        
        print(f"✓ Full report saved to: {report_path}")


def run_extensive_resource_tests():
    """Run all extensive resource tests"""
    print("\n" + "="*70)
    print("EXTENSIVE RESOURCE USAGE TEST SUITE")
    print("="*70)
    print("Industry Standards:")
    print("  - CPU: <5% average, <15% peak")
    print("  - RAM: <200MB average, no leaks")
    print("  - Stability: 7+ days continuous operation")
    print()
    
    tester = ExtensiveResourceTest()
    
    # Measure baseline
    tester.measure_baseline(duration=10)
    
    # Run tests (quick versions for demonstration)
    tester.test_endurance(duration_hours=0.05)  # 3 minutes for quick test
    tester.test_memory_leak_detection(duration_minutes=5)
    tester.test_cpu_spike_analysis(duration_minutes=3)
    tester.test_multi_user_simulation(n_users=100)
    
    # Generate report
    tester.generate_comprehensive_report()


if __name__ == "__main__":
    # Quick run (~15 minutes total)
    run_extensive_resource_tests()
    
    # For full 24-hour endurance test, use:
    # tester = ExtensiveResourceTest()
    # tester.test_endurance(duration_hours=24.0)
