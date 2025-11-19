"""
Unit tests for benchmark suite
"""

import unittest
import json
from pathlib import Path
import sys

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from benchmarks.industry_comparison import IndustryBenchmark


class TestIndustryBenchmark(unittest.TestCase):
    """Test benchmark functionality"""
    
    def setUp(self):
        """Set up test fixture"""
        self.benchmark = IndustryBenchmark()
    
    def test_initialization(self):
        """Test benchmark initialization"""
        self.assertIsNotNone(self.benchmark)
        self.assertIn('crowdstrike', self.benchmark.industry_standards)
        self.assertIn('sentinelone', self.benchmark.industry_standards)
        self.assertIn('microsoft_defender', self.benchmark.industry_standards)
    
    def test_detection_rate_benchmark(self):
        """Test detection rate benchmark"""
        results = self.benchmark.benchmark_detection_rate()
        
        self.assertIn('detection_rate', results)
        self.assertIn('scenarios_tested', results)
        self.assertIn('scenarios_detected', results)
        self.assertIn('rating', results)
        
        # Detection rate should be between 0 and 1
        self.assertGreaterEqual(results['detection_rate'], 0)
        self.assertLessEqual(results['detection_rate'], 1)
        
        # Should test 100 scenarios
        self.assertEqual(results['scenarios_tested'], 100)
    
    def test_false_positive_benchmark(self):
        """Test false positive benchmark"""
        results = self.benchmark.benchmark_false_positives()
        
        self.assertIn('false_positive_rate', results)
        self.assertIn('rating', results)
        
        # FP rate should be low
        self.assertLess(results['false_positive_rate'], 0.02)  # <2%
    
    def test_response_time_benchmark(self):
        """Test response time benchmark"""
        results = self.benchmark.benchmark_response_time()
        
        self.assertIn('mttd', results)
        self.assertIn('mttr', results)
        self.assertIn('rating', results)
        
        # Should be fast (sub-second for local ML)
        self.assertLess(results['mttd'], 1.0)
        self.assertLess(results['mttr'], 1.0)
    
    def test_throughput_benchmark(self):
        """Test throughput benchmark"""
        results = self.benchmark.benchmark_throughput()
        
        self.assertIn('throughput', results)
        self.assertIn('rating', results)
        
        # Should process some events
        self.assertGreater(results['throughput'], 0)
    
    def test_privacy_benchmark(self):
        """Test privacy benchmark"""
        results = self.benchmark.benchmark_privacy_compliance()
        
        self.assertIn('privacy_score', results)
        self.assertIn('features', results)
        self.assertIn('rating', results)
        
        # Should have high privacy score
        self.assertGreater(results['privacy_score'], 0.8)
    
    def test_cost_benchmark(self):
        """Test cost benchmark"""
        results = self.benchmark.benchmark_cost_efficiency()
        
        self.assertIn('price_per_endpoint', results)
        self.assertIn('tco_5year', results)
        self.assertIn('savings_vs_crowdstrike', results)
        self.assertIn('rating', results)
        
        # Should have positive savings
        self.assertGreater(results['savings_vs_crowdstrike'], 0)
    
    def test_generate_report(self):
        """Test report generation"""
        # Run some benchmarks
        self.benchmark.benchmark_detection_rate()
        self.benchmark.benchmark_privacy_compliance()
        self.benchmark.benchmark_cost_efficiency()
        
        # Generate report
        results = self.benchmark.generate_comparison_report()
        
        self.assertIsNotNone(results)
        self.assertIn('detection', results)
        self.assertIn('privacy', results)
        self.assertIn('cost', results)
        
        # Check if file was created
        report_path = Path('benchmarks/results/industry_comparison_report.json')
        self.assertTrue(report_path.exists())
        
        # Verify JSON is valid
        with open(report_path, 'r') as f:
            loaded_results = json.load(f)
        
        self.assertEqual(loaded_results, results)


class TestBenchmarkAccuracy(unittest.TestCase):
    """Test benchmark accuracy and realism"""
    
    def setUp(self):
        """Set up test fixture"""
        self.benchmark = IndustryBenchmark()
    
    def test_industry_standards_realistic(self):
        """Test that industry standards are realistic"""
        for vendor, metrics in self.benchmark.industry_standards.items():
            # Detection rate should be high but not perfect
            self.assertGreaterEqual(metrics['detection_rate'], 0.90)
            self.assertLessEqual(metrics['detection_rate'], 1.0)
            
            # False positive rate should be low
            self.assertGreater(metrics['false_positive_rate'], 0)
            self.assertLess(metrics['false_positive_rate'], 0.01)
            
            # CPU impact should be reasonable
            self.assertGreater(metrics['cpu_impact'], 0)
            self.assertLess(metrics['cpu_impact'], 0.10)  # <10%
            
            # RAM impact should be reasonable
            self.assertGreater(metrics['ram_impact_mb'], 50)
            self.assertLess(metrics['ram_impact_mb'], 500)
            
            # Prices should be positive
            self.assertGreater(metrics['price_per_endpoint'], 0)
    
    def test_detection_consistency(self):
        """Test that detection benchmark is consistent"""
        results1 = self.benchmark.benchmark_detection_rate()
        results2 = self.benchmark.benchmark_detection_rate()
        
        # Results should be similar (within 10%)
        diff = abs(results1['detection_rate'] - results2['detection_rate'])
        self.assertLess(diff, 0.10)
    
    def test_rating_thresholds(self):
        """Test that rating thresholds are correct"""
        # Test detection rate ratings
        self.benchmark.results['detection'] = {'detection_rate': 0.99}
        rating = self.benchmark.benchmark_detection_rate()['rating']
        self.assertIn('EXCELLENT', rating)
        
        self.benchmark.results['detection'] = {'detection_rate': 0.96}
        rating = self.benchmark.benchmark_detection_rate()['rating']
        self.assertIn('VERY GOOD', rating)


if __name__ == '__main__':
    unittest.main()
