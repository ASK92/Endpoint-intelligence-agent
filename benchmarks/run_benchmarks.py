"""
Quick benchmark runner script
Usage: python benchmarks/run_benchmarks.py [--test TEST_NAME] [--output FORMAT]
"""

import argparse
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from industry_comparison import IndustryBenchmark


def main():
    parser = argparse.ArgumentParser(
        description='Run industry-standard benchmarks for Endpoint Intelligence Agent'
    )
    parser.add_argument(
        '--test',
        choices=['detection', 'false_positives', 'performance', 'response', 
                 'throughput', 'privacy', 'cost', 'all'],
        default='all',
        help='Specific test to run (default: all)'
    )
    parser.add_argument(
        '--output',
        choices=['console', 'json', 'html'],
        default='console',
        help='Output format (default: console)'
    )
    parser.add_argument(
        '--save',
        action='store_true',
        help='Save results to file'
    )
    
    args = parser.parse_args()
    
    print("="*60)
    print("ENDPOINT INTELLIGENCE AGENT - INDUSTRY BENCHMARK")
    print("="*60)
    print()
    
    benchmark = IndustryBenchmark()
    
    # Run requested tests
    if args.test == 'all':
        print("Running full benchmark suite...\n")
        benchmark.benchmark_detection_rate()
        benchmark.benchmark_false_positives()
        benchmark.benchmark_performance_impact()
        benchmark.benchmark_response_time()
        benchmark.benchmark_throughput()
        benchmark.benchmark_privacy_compliance()
        benchmark.benchmark_cost_efficiency()
        benchmark.generate_comparison_report()
        
    elif args.test == 'detection':
        benchmark.benchmark_detection_rate()
        
    elif args.test == 'false_positives':
        benchmark.benchmark_false_positives()
        
    elif args.test == 'performance':
        benchmark.benchmark_performance_impact()
        
    elif args.test == 'response':
        benchmark.benchmark_response_time()
        
    elif args.test == 'throughput':
        benchmark.benchmark_throughput()
        
    elif args.test == 'privacy':
        benchmark.benchmark_privacy_compliance()
        
    elif args.test == 'cost':
        benchmark.benchmark_cost_efficiency()
    
    # Save results if requested
    if args.save and args.test != 'all':
        import json
        output_file = Path('benchmarks/results') / f'{args.test}_results.json'
        output_file.parent.mkdir(parents=True, exist_ok=True)
        
        with open(output_file, 'w') as f:
            json.dump(benchmark.results, f, indent=2)
        
        print(f"\n✓ Results saved to: {output_file}")
    
    print("\n" + "="*60)
    print("BENCHMARK COMPLETE")
    print("="*60)


if __name__ == '__main__':
    main()
