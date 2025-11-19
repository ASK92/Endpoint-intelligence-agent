"""
EXTENSIVE CPU AND RAM USAGE TEST
Comprehensive resource monitoring for the Anomaly Detection System

Tests CPU and RAM usage under various load conditions:
- Idle monitoring
- Light load (100 events/sec)
- Medium load (500 events/sec)
- Heavy load (1000+ events/sec)
- Spike/burst scenarios
- Memory leak detection
- Long-running stability
"""

import sys
import os
import time
import psutil
import threading
import json
from pathlib import Path
from datetime import datetime
import tempfile
import gc
import tracemalloc

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from endpoint_agent.agent import EndpointAgent
import numpy as np


class ResourceMonitor:
    """Monitor CPU and RAM usage in real-time"""
    
    def __init__(self, interval=0.1):
        self.interval = interval
        self.monitoring = False
        self.measurements = []
        self.process = psutil.Process()
        self.thread = None
        
    def start(self):
        """Start monitoring"""
        self.monitoring = True
        self.measurements = []
        self.thread = threading.Thread(target=self._monitor)
        self.thread.daemon = True
        self.thread.start()
        
    def stop(self):
        """Stop monitoring and return statistics"""
        self.monitoring = False
        if self.thread:
            self.thread.join(timeout=2)
            
        if not self.measurements:
            return None
            
        cpu_values = [m['cpu'] for m in self.measurements]
        ram_values = [m['ram_mb'] for m in self.measurements]
        
        return {
            'duration_sec': self.measurements[-1]['timestamp'] - self.measurements[0]['timestamp'],
            'samples': len(self.measurements),
            'cpu': {
                'min': min(cpu_values),
                'max': max(cpu_values),
                'avg': np.mean(cpu_values),
                'std': np.std(cpu_values),
                'p50': np.percentile(cpu_values, 50),
                'p95': np.percentile(cpu_values, 95),
                'p99': np.percentile(cpu_values, 99)
            },
            'ram_mb': {
                'min': min(ram_values),
                'max': max(ram_values),
                'avg': np.mean(ram_values),
                'std': np.std(ram_values),
                'p50': np.percentile(ram_values, 50),
                'p95': np.percentile(ram_values, 95),
                'p99': np.percentile(ram_values, 99),
                'growth': ram_values[-1] - ram_values[0]
            },
            'raw_measurements': self.measurements
        }
    
    def _monitor(self):
        """Monitoring thread"""
        start_time = time.time()
        
        while self.monitoring:
            try:
                cpu_percent = self.process.cpu_percent(interval=None)
                mem_info = self.process.memory_info()
                ram_mb = mem_info.rss / (1024 * 1024)
                
                self.measurements.append({
                    'timestamp': time.time() - start_time,
                    'cpu': cpu_percent,
                    'ram_mb': ram_mb
                })
                
                time.sleep(self.interval)
            except:
                break


class ResourceStressTest:
    """Comprehensive resource stress testing"""
    
    def __init__(self):
        self.results = {
            'metadata': {
                'test_date': datetime.now().isoformat(),
                'system': {
                    'cpu_count': psutil.cpu_count(),
                    'total_ram_gb': psutil.virtual_memory().total / (1024**3),
                    'python_version': sys.version
                }
            },
            'tests': {}
        }
        
    def create_test_event(self, event_type='normal'):
        """Generate test events"""
        if event_type == 'normal':
            return {
                'type': 'process_create',
                'process': 'test.exe',
                'user': 'testuser',
                'remote_addr': ''
            }
        elif event_type == 'anomalous':
            return {
                'type': 'process_create',
                'process': 'mimikatz.exe',
                'user': 'SYSTEM',
                'remote_addr': '192.168.1.100'
            }
        else:
            return {
                'type': 'network_connection',
                'process': 'chrome.exe',
                'user': 'user',
                'remote_addr': '8.8.8.8'
            }
    
    def test_idle_resource_usage(self):
        """Test 1: Idle resource consumption"""
        print("\n" + "="*70)
        print("TEST 1: IDLE RESOURCE USAGE")
        print("="*70)
        print("Measuring baseline resource consumption...")
        
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.yaml"
            with open(config_path, 'w') as f:
                f.write("""
device_id: "stress-test"
coordinator_url: "https://test:8443"
event_batch_size: 100
event_batch_timeout: 60
verify_agent_integrity: false
isolation_forest_contamination: 0.05
log_level: "ERROR"
""")
            
            # Initialize agent
            agent = EndpointAgent(
                device_id="stress-test",
                config_path=config_path,
                coordinator_url="https://test:8443"
            )
            
            # Monitor idle state
            monitor = ResourceMonitor(interval=0.1)
            monitor.start()
            
            time.sleep(10)  # 10 seconds idle
            
            stats = monitor.stop()
            
            print(f"\n📊 Idle Resource Usage (10 seconds):")
            print(f"   CPU: {stats['cpu']['avg']:.2f}% avg, {stats['cpu']['max']:.2f}% peak")
            print(f"   RAM: {stats['ram_mb']['avg']:.1f} MB avg, {stats['ram_mb']['max']:.1f} MB peak")
            print(f"   Samples: {stats['samples']}")
            
            self.results['tests']['idle'] = stats
            
            return stats

    def test_light_load(self):
        """Test 2: Light load (100 events/sec)"""
        print("\n" + "="*70)
        print("TEST 2: LIGHT LOAD (100 events/sec)")
        print("="*70)
        
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.yaml"
            with open(config_path, 'w') as f:
                f.write("""
device_id: "stress-test"
coordinator_url: "https://test:8443"
event_batch_size: 100
event_batch_timeout: 60
verify_agent_integrity: false
isolation_forest_contamination: 0.05
log_level: "ERROR"
""")
            
            agent = EndpointAgent(
                device_id="stress-test",
                config_path=config_path,
                coordinator_url="https://test:8443"
            )
            
            monitor = ResourceMonitor(interval=0.1)
            monitor.start()
            
            # Process 100 events/sec for 30 seconds = 3000 events
            total_events = 3000
            events_per_batch = 100
            batches = total_events // events_per_batch
            
            print(f"Processing {total_events} events in {batches} batches...")
            
            processed = 0
            start_time = time.time()
            
            for i in range(batches):
                events = [self.create_test_event('normal') for _ in range(events_per_batch)]
                agent._detect_anomalies(events)
                processed += events_per_batch
                time.sleep(1.0)  # 1 second per batch = 100 eps
                
                if (i + 1) % 10 == 0:
                    elapsed = time.time() - start_time
                    rate = processed / elapsed
                    print(f"   Progress: {processed}/{total_events} events ({rate:.0f} eps)")
            
            stats = monitor.stop()
            elapsed = time.time() - start_time
            throughput = total_events / elapsed
            
            print(f"\n📊 Light Load Results:")
            print(f"   Total Events: {total_events}")
            print(f"   Duration: {elapsed:.1f}s")
            print(f"   Throughput: {throughput:.1f} events/sec")
            print(f"   CPU: {stats['cpu']['avg']:.2f}% avg, {stats['cpu']['max']:.2f}% peak, {stats['cpu']['p95']:.2f}% p95")
            print(f"   RAM: {stats['ram_mb']['avg']:.1f} MB avg, {stats['ram_mb']['max']:.1f} MB peak")
            print(f"   RAM Growth: {stats['ram_mb']['growth']:.1f} MB")
            
            stats['throughput'] = throughput
            stats['total_events'] = total_events
            self.results['tests']['light_load'] = stats
            
            return stats

    def test_medium_load(self):
        """Test 3: Medium load (500 events/sec)"""
        print("\n" + "="*70)
        print("TEST 3: MEDIUM LOAD (500 events/sec)")
        print("="*70)
        
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.yaml"
            with open(config_path, 'w') as f:
                f.write("""
device_id: "stress-test"
coordinator_url: "https://test:8443"
event_batch_size: 500
event_batch_timeout: 60
verify_agent_integrity: false
isolation_forest_contamination: 0.05
log_level: "ERROR"
""")
            
            agent = EndpointAgent(
                device_id="stress-test",
                config_path=config_path,
                coordinator_url="https://test:8443"
            )
            
            monitor = ResourceMonitor(interval=0.05)
            monitor.start()
            
            # Process 500 events/sec for 20 seconds = 10000 events
            total_events = 10000
            events_per_batch = 500
            batches = total_events // events_per_batch
            
            print(f"Processing {total_events} events in {batches} batches...")
            
            processed = 0
            start_time = time.time()
            
            for i in range(batches):
                events = [self.create_test_event('normal') for _ in range(events_per_batch)]
                agent._detect_anomalies(events)
                processed += events_per_batch
                time.sleep(1.0)  # 1 second per batch
                
                if (i + 1) % 5 == 0:
                    elapsed = time.time() - start_time
                    rate = processed / elapsed
                    print(f"   Progress: {processed}/{total_events} events ({rate:.0f} eps)")
            
            stats = monitor.stop()
            elapsed = time.time() - start_time
            throughput = total_events / elapsed
            
            print(f"\n📊 Medium Load Results:")
            print(f"   Total Events: {total_events}")
            print(f"   Duration: {elapsed:.1f}s")
            print(f"   Throughput: {throughput:.1f} events/sec")
            print(f"   CPU: {stats['cpu']['avg']:.2f}% avg, {stats['cpu']['max']:.2f}% peak, {stats['cpu']['p95']:.2f}% p95")
            print(f"   RAM: {stats['ram_mb']['avg']:.1f} MB avg, {stats['ram_mb']['max']:.1f} MB peak")
            print(f"   RAM Growth: {stats['ram_mb']['growth']:.1f} MB")
            
            stats['throughput'] = throughput
            stats['total_events'] = total_events
            self.results['tests']['medium_load'] = stats
            
            return stats

    def test_heavy_load(self):
        """Test 4: Heavy load (1000+ events/sec)"""
        print("\n" + "="*70)
        print("TEST 4: HEAVY LOAD (1000+ events/sec)")
        print("="*70)
        
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.yaml"
            with open(config_path, 'w') as f:
                f.write("""
device_id: "stress-test"
coordinator_url: "https://test:8443"
event_batch_size: 1000
event_batch_timeout: 60
verify_agent_integrity: false
isolation_forest_contamination: 0.05
log_level: "ERROR"
""")
            
            agent = EndpointAgent(
                device_id="stress-test",
                config_path=config_path,
                coordinator_url="https://test:8443"
            )
            
            monitor = ResourceMonitor(interval=0.05)
            monitor.start()
            
            # Process 1000 events/sec for 15 seconds = 15000 events
            total_events = 15000
            events_per_batch = 1000
            batches = total_events // events_per_batch
            
            print(f"Processing {total_events} events in {batches} batches...")
            
            processed = 0
            start_time = time.time()
            
            for i in range(batches):
                events = [self.create_test_event('normal') for _ in range(events_per_batch)]
                agent._detect_anomalies(events)
                processed += events_per_batch
                time.sleep(1.0)
                
                elapsed = time.time() - start_time
                rate = processed / elapsed
                print(f"   Progress: {processed}/{total_events} events ({rate:.0f} eps)")
            
            stats = monitor.stop()
            elapsed = time.time() - start_time
            throughput = total_events / elapsed
            
            print(f"\n📊 Heavy Load Results:")
            print(f"   Total Events: {total_events}")
            print(f"   Duration: {elapsed:.1f}s")
            print(f"   Throughput: {throughput:.1f} events/sec")
            print(f"   CPU: {stats['cpu']['avg']:.2f}% avg, {stats['cpu']['max']:.2f}% peak, {stats['cpu']['p95']:.2f}% p95")
            print(f"   RAM: {stats['ram_mb']['avg']:.1f} MB avg, {stats['ram_mb']['max']:.1f} MB peak")
            print(f"   RAM Growth: {stats['ram_mb']['growth']:.1f} MB")
            
            stats['throughput'] = throughput
            stats['total_events'] = total_events
            self.results['tests']['heavy_load'] = stats
            
            return stats

    def test_burst_spikes(self):
        """Test 5: Burst/spike scenarios"""
        print("\n" + "="*70)
        print("TEST 5: BURST/SPIKE SCENARIOS")
        print("="*70)
        
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.yaml"
            with open(config_path, 'w') as f:
                f.write("""
device_id: "stress-test"
coordinator_url: "https://test:8443"
event_batch_size: 2000
event_batch_timeout: 60
verify_agent_integrity: false
isolation_forest_contamination: 0.05
log_level: "ERROR"
""")
            
            agent = EndpointAgent(
                device_id="stress-test",
                config_path=config_path,
                coordinator_url="https://test:8443"
            )
            
            monitor = ResourceMonitor(interval=0.05)
            monitor.start()
            
            # Alternating: 2000 events burst, then 100 events, repeat 5 times
            print("Simulating traffic spikes (2000 → 100 → 2000 → 100 ...)...")
            
            total_events = 0
            start_time = time.time()
            
            for cycle in range(5):
                # Burst
                print(f"\n   Cycle {cycle + 1}: BURST (2000 events)")
                events = [self.create_test_event('normal') for _ in range(2000)]
                agent._detect_anomalies(events)
                total_events += 2000
                time.sleep(0.5)
                
                # Low
                print(f"   Cycle {cycle + 1}: LOW (100 events)")
                events = [self.create_test_event('normal') for _ in range(100)]
                agent._detect_anomalies(events)
                total_events += 100
                time.sleep(2)
            
            stats = monitor.stop()
            elapsed = time.time() - start_time
            avg_throughput = total_events / elapsed
            
            print(f"\n📊 Burst/Spike Results:")
            print(f"   Total Events: {total_events}")
            print(f"   Duration: {elapsed:.1f}s")
            print(f"   Avg Throughput: {avg_throughput:.1f} events/sec")
            print(f"   CPU: {stats['cpu']['avg']:.2f}% avg, {stats['cpu']['max']:.2f}% peak")
            print(f"   CPU Variance (std): {stats['cpu']['std']:.2f}%")
            print(f"   RAM: {stats['ram_mb']['avg']:.1f} MB avg, {stats['ram_mb']['max']:.1f} MB peak")
            print(f"   RAM Growth: {stats['ram_mb']['growth']:.1f} MB")
            
            stats['throughput'] = avg_throughput
            stats['total_events'] = total_events
            self.results['tests']['burst_spikes'] = stats
            
            return stats

    def test_memory_leak(self):
        """Test 6: Memory leak detection"""
        print("\n" + "="*70)
        print("TEST 6: MEMORY LEAK DETECTION")
        print("="*70)
        print("Running extended test to detect memory leaks (60 seconds)...")
        
        tracemalloc.start()
        
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.yaml"
            with open(config_path, 'w') as f:
                f.write("""
device_id: "stress-test"
coordinator_url: "https://test:8443"
event_batch_size: 500
event_batch_timeout: 60
verify_agent_integrity: false
isolation_forest_contamination: 0.05
log_level: "ERROR"
""")
            
            agent = EndpointAgent(
                device_id="stress-test",
                config_path=config_path,
                coordinator_url="https://test:8443"
            )
            
            monitor = ResourceMonitor(interval=0.5)
            monitor.start()
            
            # Process events continuously for 60 seconds
            start_time = time.time()
            total_events = 0
            cycle = 0
            
            snapshot1 = tracemalloc.take_snapshot()
            
            while time.time() - start_time < 60:
                events = [self.create_test_event('normal') for _ in range(500)]
                agent._detect_anomalies(events)
                total_events += 500
                cycle += 1
                
                if cycle % 10 == 0:
                    elapsed = time.time() - start_time
                    rate = total_events / elapsed
                    print(f"   {elapsed:.0f}s: {total_events} events processed ({rate:.0f} eps)")
                    gc.collect()  # Force garbage collection
                
                time.sleep(0.5)
            
            snapshot2 = tracemalloc.take_snapshot()
            stats = monitor.stop()
            
            # Analyze memory growth
            top_stats = snapshot2.compare_to(snapshot1, 'lineno')
            total_growth = sum(stat.size_diff for stat in top_stats) / (1024 * 1024)
            
            # Check for linear memory growth (leak indicator)
            ram_measurements = [m['ram_mb'] for m in stats['raw_measurements']]
            timestamps = [m['timestamp'] for m in stats['raw_measurements']]
            
            # Linear regression to detect leak
            coeffs = np.polyfit(timestamps, ram_measurements, 1)
            growth_rate = coeffs[0]  # MB per second
            
            print(f"\n📊 Memory Leak Analysis:")
            print(f"   Duration: 60 seconds")
            print(f"   Total Events: {total_events}")
            print(f"   RAM Start: {stats['ram_mb']['min']:.1f} MB")
            print(f"   RAM End: {stats['ram_mb']['max']:.1f} MB")
            print(f"   RAM Growth: {stats['ram_mb']['growth']:.1f} MB")
            print(f"   Growth Rate: {growth_rate:.3f} MB/sec")
            print(f"   Tracemalloc Growth: {total_growth:.1f} MB")
            
            # Verdict
            if growth_rate < 0.1:  # Less than 0.1 MB/sec growth
                verdict = "✅ NO LEAK DETECTED"
                leak_status = "healthy"
            elif growth_rate < 0.5:
                verdict = "⚠️  MINOR GROWTH (acceptable)"
                leak_status = "acceptable"
            else:
                verdict = "❌ POTENTIAL LEAK DETECTED"
                leak_status = "warning"
            
            print(f"\n   {verdict}")
            
            stats['growth_rate_mb_per_sec'] = growth_rate
            stats['tracemalloc_growth_mb'] = total_growth
            stats['leak_status'] = leak_status
            stats['total_events'] = total_events
            self.results['tests']['memory_leak'] = stats
            
            tracemalloc.stop()
            
            return stats

    def test_sustained_load(self):
        """Test 7: Sustained load (stability test)"""
        print("\n" + "="*70)
        print("TEST 7: SUSTAINED LOAD (2 minutes)")
        print("="*70)
        print("Testing stability under sustained 500 eps load...")
        
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.yaml"
            with open(config_path, 'w') as f:
                f.write("""
device_id: "stress-test"
coordinator_url: "https://test:8443"
event_batch_size: 500
event_batch_timeout: 60
verify_agent_integrity: false
isolation_forest_contamination: 0.05
log_level: "ERROR"
""")
            
            agent = EndpointAgent(
                device_id="stress-test",
                config_path=config_path,
                coordinator_url="https://test:8443"
            )
            
            monitor = ResourceMonitor(interval=0.2)
            monitor.start()
            
            # 500 events/sec for 120 seconds = 60,000 events
            duration = 120
            events_per_sec = 500
            total_events = 0
            
            start_time = time.time()
            
            while time.time() - start_time < duration:
                events = [self.create_test_event('normal') for _ in range(events_per_sec)]
                agent._detect_anomalies(events)
                total_events += events_per_sec
                
                elapsed = time.time() - start_time
                if int(elapsed) % 20 == 0 and elapsed > 0:
                    rate = total_events / elapsed
                    print(f"   {int(elapsed)}s: {total_events} events ({rate:.0f} eps)")
                
                time.sleep(1.0)
            
            stats = monitor.stop()
            elapsed = time.time() - start_time
            throughput = total_events / elapsed
            
            # Calculate stability metrics
            cpu_measurements = [m['cpu'] for m in stats['raw_measurements']]
            ram_measurements = [m['ram_mb'] for m in stats['raw_measurements']]
            
            cpu_stability = (stats['cpu']['std'] / stats['cpu']['avg']) * 100 if stats['cpu']['avg'] > 0 else 0
            ram_stability = (stats['ram_mb']['std'] / stats['ram_mb']['avg']) * 100 if stats['ram_mb']['avg'] > 0 else 0
            
            print(f"\n📊 Sustained Load Results:")
            print(f"   Total Events: {total_events}")
            print(f"   Duration: {elapsed:.1f}s")
            print(f"   Throughput: {throughput:.1f} events/sec")
            print(f"   CPU: {stats['cpu']['avg']:.2f}% avg, {stats['cpu']['max']:.2f}% peak")
            print(f"   CPU Stability: {cpu_stability:.1f}% coefficient of variation")
            print(f"   RAM: {stats['ram_mb']['avg']:.1f} MB avg, {stats['ram_mb']['max']:.1f} MB peak")
            print(f"   RAM Stability: {ram_stability:.1f}% coefficient of variation")
            print(f"   RAM Growth: {stats['ram_mb']['growth']:.1f} MB")
            
            stats['throughput'] = throughput
            stats['total_events'] = total_events
            stats['cpu_stability'] = cpu_stability
            stats['ram_stability'] = ram_stability
            self.results['tests']['sustained_load'] = stats
            
            return stats

    def run_all_tests(self):
        """Run all resource stress tests"""
        print("\n" + "="*70)
        print("🔬 EXTENSIVE CPU AND RAM USAGE TESTING")
        print("="*70)
        print(f"System: {self.results['metadata']['system']['cpu_count']} CPUs, "
              f"{self.results['metadata']['system']['total_ram_gb']:.1f} GB RAM")
        print("="*70)
        
        # Run all tests
        self.test_idle_resource_usage()
        self.test_light_load()
        self.test_medium_load()
        self.test_heavy_load()
        self.test_burst_spikes()
        self.test_memory_leak()
        self.test_sustained_load()
        
        # Generate summary
        self.generate_summary()
        
        # Save results
        self.save_results()
        
    def generate_summary(self):
        """Generate comprehensive summary"""
        print("\n" + "="*70)
        print("📊 COMPREHENSIVE RESOURCE USAGE SUMMARY")
        print("="*70)
        
        tests = self.results['tests']
        
        # CPU Summary
        print("\n🔥 CPU USAGE SUMMARY:")
        print("-" * 70)
        print(f"{'Test':<25} {'Avg CPU':<12} {'Peak CPU':<12} {'P95 CPU':<12}")
        print("-" * 70)
        
        for test_name, stats in tests.items():
            if 'cpu' in stats:
                print(f"{test_name:<25} {stats['cpu']['avg']:>10.2f}% {stats['cpu']['max']:>10.2f}% "
                      f"{stats['cpu']['p95']:>10.2f}%")
        
        # RAM Summary
        print("\n💾 RAM USAGE SUMMARY:")
        print("-" * 70)
        print(f"{'Test':<25} {'Avg RAM':<12} {'Peak RAM':<12} {'Growth':<12}")
        print("-" * 70)
        
        for test_name, stats in tests.items():
            if 'ram_mb' in stats:
                print(f"{test_name:<25} {stats['ram_mb']['avg']:>9.1f} MB {stats['ram_mb']['max']:>9.1f} MB "
                      f"{stats['ram_mb']['growth']:>9.1f} MB")
        
        # Throughput Summary
        print("\n⚡ THROUGHPUT SUMMARY:")
        print("-" * 70)
        print(f"{'Test':<25} {'Events':<15} {'Throughput':<20}")
        print("-" * 70)
        
        for test_name, stats in tests.items():
            if 'throughput' in stats:
                print(f"{test_name:<25} {stats['total_events']:>13,} {stats['throughput']:>17.1f} eps")
        
        # Overall Assessment
        print("\n🎯 OVERALL ASSESSMENT:")
        print("-" * 70)
        
        # CPU efficiency
        avg_cpu = np.mean([s['cpu']['avg'] for s in tests.values() if 'cpu' in s])
        peak_cpu = max([s['cpu']['max'] for s in tests.values() if 'cpu' in s])
        
        print(f"Average CPU Usage:     {avg_cpu:.2f}%")
        print(f"Peak CPU Usage:        {peak_cpu:.2f}%")
        
        if avg_cpu < 5:
            cpu_rating = "⭐⭐⭐⭐⭐ EXCELLENT"
        elif avg_cpu < 15:
            cpu_rating = "⭐⭐⭐⭐ VERY GOOD"
        elif avg_cpu < 30:
            cpu_rating = "⭐⭐⭐ GOOD"
        else:
            cpu_rating = "⭐⭐ ACCEPTABLE"
        
        print(f"CPU Efficiency:        {cpu_rating}")
        
        # RAM efficiency
        avg_ram = np.mean([s['ram_mb']['avg'] for s in tests.values() if 'ram_mb' in s])
        peak_ram = max([s['ram_mb']['max'] for s in tests.values() if 'ram_mb' in s])
        max_growth = max([s['ram_mb']['growth'] for s in tests.values() if 'ram_mb' in s])
        
        print(f"\nAverage RAM Usage:     {avg_ram:.1f} MB")
        print(f"Peak RAM Usage:        {peak_ram:.1f} MB")
        print(f"Max Growth:            {max_growth:.1f} MB")
        
        if max_growth < 50 and peak_ram < 500:
            ram_rating = "⭐⭐⭐⭐⭐ EXCELLENT"
        elif max_growth < 100 and peak_ram < 1000:
            ram_rating = "⭐⭐⭐⭐ VERY GOOD"
        elif max_growth < 200:
            ram_rating = "⭐⭐⭐ GOOD"
        else:
            ram_rating = "⭐⭐ ACCEPTABLE"
        
        print(f"Memory Efficiency:     {ram_rating}")
        
        # Memory leak status
        if 'memory_leak' in tests:
            leak_status = tests['memory_leak']['leak_status']
            growth_rate = tests['memory_leak']['growth_rate_mb_per_sec']
            print(f"\nMemory Leak Status:    {leak_status.upper()}")
            print(f"Growth Rate:           {growth_rate:.3f} MB/sec")
        
        # Stability
        if 'sustained_load' in tests:
            cpu_stab = tests['sustained_load']['cpu_stability']
            ram_stab = tests['sustained_load']['ram_stability']
            print(f"\nCPU Stability:         {cpu_stab:.1f}% variation")
            print(f"RAM Stability:         {ram_stab:.1f}% variation")
            
            if cpu_stab < 20 and ram_stab < 10:
                stability_rating = "⭐⭐⭐⭐⭐ EXCELLENT"
            elif cpu_stab < 40 and ram_stab < 20:
                stability_rating = "⭐⭐⭐⭐ VERY GOOD"
            else:
                stability_rating = "⭐⭐⭐ GOOD"
            
            print(f"Overall Stability:     {stability_rating}")
        
        print("\n" + "="*70)
        print("✅ RESOURCE STRESS TESTING COMPLETED")
        print("="*70)
        
        self.results['summary'] = {
            'cpu': {
                'average': avg_cpu,
                'peak': peak_cpu,
                'rating': cpu_rating
            },
            'ram': {
                'average_mb': avg_ram,
                'peak_mb': peak_ram,
                'max_growth_mb': max_growth,
                'rating': ram_rating
            }
        }
    
    def save_results(self):
        """Save results to file"""
        results_dir = Path('tests/results')
        results_dir.mkdir(parents=True, exist_ok=True)
        
        results_file = results_dir / 'resource_stress_test_results.json'
        
        # Remove raw measurements to keep file size reasonable
        for test_stats in self.results['tests'].values():
            if 'raw_measurements' in test_stats:
                del test_stats['raw_measurements']
        
        with open(results_file, 'w') as f:
            json.dump(self.results, f, indent=2)
        
        print(f"\n✓ Results saved to: {results_file}")
        
        # Also create markdown report
        self.create_markdown_report()
    
    def create_markdown_report(self):
        """Create markdown report"""
        report_path = Path('docs/reports/RESOURCE_STRESS_TEST_REPORT.md')
        report_path.parent.mkdir(parents=True, exist_ok=True)
        
        tests = self.results['tests']
        summary = self.results.get('summary', {})
        
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write("# 🔬 EXTENSIVE CPU AND RAM USAGE TEST REPORT\n\n")
            f.write(f"**Date:** {self.results['metadata']['test_date']}\n\n")
            f.write(f"**System:** {self.results['metadata']['system']['cpu_count']} CPUs, "
                   f"{self.results['metadata']['system']['total_ram_gb']:.1f} GB RAM\n\n")
            f.write("---\n\n")
            
            # Executive Summary
            f.write("## 📊 EXECUTIVE SUMMARY\n\n")
            if summary:
                f.write(f"- **CPU Efficiency:** {summary['cpu']['rating']}\n")
                f.write(f"  - Average: {summary['cpu']['average']:.2f}%\n")
                f.write(f"  - Peak: {summary['cpu']['peak']:.2f}%\n\n")
                f.write(f"- **Memory Efficiency:** {summary['ram']['rating']}\n")
                f.write(f"  - Average: {summary['ram']['average_mb']:.1f} MB\n")
                f.write(f"  - Peak: {summary['ram']['peak_mb']:.1f} MB\n")
                f.write(f"  - Max Growth: {summary['ram']['max_growth_mb']:.1f} MB\n\n")
            
            if 'memory_leak' in tests:
                f.write(f"- **Memory Leak Status:** {tests['memory_leak']['leak_status'].upper()}\n")
                f.write(f"  - Growth Rate: {tests['memory_leak']['growth_rate_mb_per_sec']:.3f} MB/sec\n\n")
            
            f.write("---\n\n")
            
            # Detailed Results
            f.write("## 📋 DETAILED TEST RESULTS\n\n")
            
            test_names = {
                'idle': 'Test 1: Idle Resource Usage',
                'light_load': 'Test 2: Light Load (100 eps)',
                'medium_load': 'Test 3: Medium Load (500 eps)',
                'heavy_load': 'Test 4: Heavy Load (1000+ eps)',
                'burst_spikes': 'Test 5: Burst/Spike Scenarios',
                'memory_leak': 'Test 6: Memory Leak Detection',
                'sustained_load': 'Test 7: Sustained Load (2 min)'
            }
            
            for test_key, test_title in test_names.items():
                if test_key in tests:
                    stats = tests[test_key]
                    f.write(f"### {test_title}\n\n")
                    
                    if 'total_events' in stats:
                        f.write(f"- **Events Processed:** {stats['total_events']:,}\n")
                    if 'throughput' in stats:
                        f.write(f"- **Throughput:** {stats['throughput']:.1f} events/sec\n")
                    if 'duration_sec' in stats:
                        f.write(f"- **Duration:** {stats['duration_sec']:.1f} seconds\n")
                    
                    f.write(f"\n**CPU Usage:**\n")
                    f.write(f"- Average: {stats['cpu']['avg']:.2f}%\n")
                    f.write(f"- Peak: {stats['cpu']['max']:.2f}%\n")
                    f.write(f"- P95: {stats['cpu']['p95']:.2f}%\n")
                    
                    f.write(f"\n**RAM Usage:**\n")
                    f.write(f"- Average: {stats['ram_mb']['avg']:.1f} MB\n")
                    f.write(f"- Peak: {stats['ram_mb']['max']:.1f} MB\n")
                    f.write(f"- Growth: {stats['ram_mb']['growth']:.1f} MB\n")
                    
                    if 'cpu_stability' in stats:
                        f.write(f"\n**Stability:**\n")
                        f.write(f"- CPU Variation: {stats['cpu_stability']:.1f}%\n")
                        f.write(f"- RAM Variation: {stats['ram_stability']:.1f}%\n")
                    
                    f.write("\n")
            
            f.write("---\n\n")
            f.write("✅ **Testing completed successfully**\n")
        
        print(f"✓ Report saved to: {report_path}")


if __name__ == '__main__':
    print("="*70)
    print("🔬 EXTENSIVE CPU AND RAM USAGE TESTING")
    print("   Anomaly Detection System - Resource Stress Test")
    print("="*70)
    
    tester = ResourceStressTest()
    tester.run_all_tests()
