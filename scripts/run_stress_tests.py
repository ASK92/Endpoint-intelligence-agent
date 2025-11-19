"""
Comprehensive Stress Test Runner
Runs all stress tests and generates reports.
"""

import subprocess
import sys
import time
from pathlib import Path


def run_benchmarks():
    """Run pytest-benchmark tests"""
    print("="*60)
    print("RUNNING PERFORMANCE BENCHMARKS")
    print("="*60)
    
    result = subprocess.run([
        sys.executable, "-m", "pytest",
        "tests/stress/test_performance_benchmarks.py",
        "-v",
        "--benchmark-only",
        "--benchmark-histogram"
    ])
    
    return result.returncode == 0


def run_stress_tests():
    """Run stress test scenarios"""
    print("\n" + "="*60)
    print("RUNNING STRESS TEST SCENARIOS")
    print("="*60)
    
    result = subprocess.run([
        sys.executable, "-m", "pytest",
        "tests/stress/test_stress_scenarios.py",
        "-v",
        "-s"
    ])
    
    return result.returncode == 0


def run_locust_test():
    """Run Locust load test"""
    print("\n" + "="*60)
    print("STARTING LOCUST LOAD TEST")
    print("="*60)
    print("\nStarting coordinator API in background...")
    
    # Start API server
    import subprocess
    api_process = subprocess.Popen([
        sys.executable, "-m", "endpoint_agent.coordinator.api.main"
    ])
    
    time.sleep(5)  # Wait for startup
    
    print("Starting Locust web UI...")
    print("Visit http://localhost:8089 to run load tests\n")
    
    try:
        subprocess.run([
            "locust",
            "-f", "tests/stress/locustfile.py",
            "--host=https://localhost:8443"
        ])
    except KeyboardInterrupt:
        print("\nStopping load test...")
    finally:
        api_process.terminate()
        api_process.wait()
    
    return True


def generate_report():
    """Generate comprehensive stress test report"""
    print("\n" + "="*60)
    print("STRESS TEST REPORT")
    print("="*60)
    
    # Check benchmark results
    benchmark_path = Path(".benchmarks")
    if benchmark_path.exists():
        print("\n✓ Benchmark results saved to .benchmarks/")
        print("  View with: pytest-benchmark compare")
    
    # Check histogram
    histogram_path = Path("benchmark_histogram.svg")
    if histogram_path.exists():
        print(f"\n✓ Benchmark histogram: {histogram_path}")
    
    print("\n" + "="*60)
    print("STRESS TEST COMPLETE")
    print("="*60)


def main():
    """Run all stress tests"""
    print("COMPREHENSIVE STRESS TEST SUITE")
    print("="*60)
    
    results = []
    
    # Run benchmarks
    results.append(("Benchmarks", run_benchmarks()))
    
    # Run stress tests
    results.append(("Stress Tests", run_stress_tests()))
    
    # Optionally run Locust (interactive)
    response = input("\nRun Locust load test? (y/n): ")
    if response.lower() == 'y':
        results.append(("Load Test", run_locust_test()))
    
    # Generate report
    generate_report()
    
    # Summary
    print("\nSUMMARY:")
    for name, passed in results:
        status = "✓ PASS" if passed else "✗ FAIL"
        print(f"  {name}: {status}")
    
    all_passed = all(result[1] for result in results)
    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
