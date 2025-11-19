#!/usr/bin/env python3
"""
Production Readiness Assessment Script
Automated checks for deployment readiness
"""

import sys
import subprocess
import json
from pathlib import Path
from typing import Dict, List, Tuple
import importlib.util

def run_command(cmd: str) -> Tuple[int, str, str]:
    """Run shell command and return exit code, stdout, stderr"""
    try:
        result = subprocess.run(
            cmd.split(),
            capture_output=True,
            text=True,
            timeout=30
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return 1, "", "Command timed out"
    except Exception as e:
        return 1, "", str(e)

def check_tests() -> Dict[str, any]:
    """Check test suite status"""
    print("🧪 Checking test suite...")
    
    # Run pytest with JSON output
    code, stdout, stderr = run_command("python -m pytest tests/ --tb=short -q")
    
    if code == 0:
        # Count tests from stdout
        lines = stdout.strip().split('\n')
        for line in lines:
            if 'passed' in line:
                try:
                    passed = int(line.split()[0])
                    return {
                        "status": "✅ PASS",
                        "total_tests": passed,
                        "pass_rate": "100%",
                        "details": f"{passed} tests passed"
                    }
                except:
                    pass
        
        return {
            "status": "✅ PASS",
            "total_tests": "Unknown",
            "pass_rate": "100%",
            "details": "All tests passed"
        }
    else:
        return {
            "status": "❌ FAIL",
            "total_tests": "Unknown",
            "pass_rate": "< 100%",
            "details": f"Tests failed: {stderr[:100]}..."
        }

def check_coverage() -> Dict[str, any]:
    """Check code coverage"""
    print("📊 Checking code coverage...")
    
    code, stdout, stderr = run_command("python -m pytest tests/ --cov=src --cov-report=term-missing")
    
    if code == 0:
        # Parse coverage from output
        lines = stdout.split('\n')
        for line in lines:
            if 'TOTAL' in line and '%' in line:
                try:
                    parts = line.split()
                    coverage_pct = parts[-1].replace('%', '')
                    coverage = int(coverage_pct)
                    
                    status = "✅ EXCELLENT" if coverage >= 80 else "⚠️ NEEDS IMPROVEMENT" if coverage >= 60 else "❌ INSUFFICIENT"
                    
                    return {
                        "status": status,
                        "coverage": f"{coverage}%",
                        "target": "80%",
                        "details": f"Current coverage: {coverage}%, Target: 80%"
                    }
                except:
                    pass
    
    return {
        "status": "❌ UNKNOWN",
        "coverage": "Unknown",
        "target": "80%",
        "details": "Could not determine coverage"
    }

def check_performance() -> Dict[str, any]:
    """Check cryptographic performance"""
    print("⚡ Checking performance...")
    
    try:
        # Import and test crypto performance
        sys.path.insert(0, 'src')
        from crypto.attestor import CryptographicEventAttestor, SecurityEvent
        import time
        
        attestor = CryptographicEventAttestor()
        
        # Performance test
        start_time = time.time()
        for i in range(1000):
            event = SecurityEvent(f"perf-{i}", time.time(), "perf", "test.exe", "target", "user", "", {}, "", i)
            attestor.sign_event(event)
        
        duration = time.time() - start_time
        rate = 1000 / duration if duration > 0 else 0
        
        status = "✅ EXCELLENT" if rate >= 10000 else "⚠️ ADEQUATE" if rate >= 5000 else "❌ INSUFFICIENT"
        
        return {
            "status": status,
            "rate": f"{rate:.0f} ops/sec",
            "target": "10,000 ops/sec",
            "details": f"Cryptographic signing: {rate:.0f} signatures/second"
        }
    
    except Exception as e:
        return {
            "status": "❌ ERROR",
            "rate": "Unknown",
            "target": "10,000 ops/sec",
            "details": f"Performance test failed: {str(e)[:100]}"
        }

def check_security_config() -> Dict[str, any]:
    """Check security configuration"""
    print("🔒 Checking security configuration...")
    
    try:
        # Load and validate config
        import yaml
        config_path = Path("config/config.yaml")
        
        if not config_path.exists():
            return {
                "status": "❌ MISSING",
                "details": "Configuration file not found"
            }
        
        with open(config_path) as f:
            config = yaml.safe_load(f)
        
        security = config.get('security', {})
        
        # Check critical security settings
        checks = [
            ('enable_ed25519_signing', True),
            ('enable_event_attestation', True),
            ('encrypt_local_storage', True),
            ('enforce_mtls', True),
            ('tamper_proof_logging', True),
            ('tls_minimum_version', 'TLSv1.3'),
            ('aes_key_size', 256),
        ]
        
        passed = 0
        total = len(checks)
        
        for setting, expected in checks:
            if security.get(setting) == expected:
                passed += 1
        
        percentage = (passed / total) * 100
        status = "✅ SECURE" if percentage >= 90 else "⚠️ NEEDS REVIEW" if percentage >= 70 else "❌ INSECURE"
        
        return {
            "status": status,
            "score": f"{passed}/{total}",
            "percentage": f"{percentage:.0f}%",
            "details": f"Security settings: {passed}/{total} optimal configurations"
        }
    
    except Exception as e:
        return {
            "status": "❌ ERROR",
            "details": f"Configuration check failed: {str(e)[:100]}"
        }

def check_dependencies() -> Dict[str, any]:
    """Check critical dependencies"""
    print("📦 Checking dependencies...")
    
    critical_deps = [
        'cryptography',
        'numpy',
        'sklearn',  # scikit-learn imports as sklearn
        'pytest',
        'yaml'      # pyyaml imports as yaml
    ]
    
    missing = []
    installed = []
    
    for dep in critical_deps:
        try:
            __import__(dep)
            installed.append(dep)
        except ImportError:
            missing.append(dep)
    
    if not missing:
        status = "✅ COMPLETE"
        details = f"All {len(critical_deps)} critical dependencies installed"
    else:
        status = "❌ MISSING"
        details = f"Missing dependencies: {', '.join(missing)}"
    
    return {
        "status": status,
        "installed": len(installed),
        "missing": len(missing),
        "details": details
    }

def generate_report() -> None:
    """Generate comprehensive production readiness report"""
    print("=" * 60)
    print("🚀 PRODUCTION READINESS ASSESSMENT")
    print("=" * 60)
    print()
    
    checks = [
        ("Test Suite", check_tests),
        ("Code Coverage", check_coverage),
        ("Performance", check_performance),
        ("Security Config", check_security_config),
        ("Dependencies", check_dependencies),
    ]
    
    results = {}
    overall_score = 0
    max_score = len(checks)
    
    for name, check_func in checks:
        print(f"Running {name} check...")
        result = check_func()
        results[name] = result
        
        # Calculate score
        if "✅" in result["status"]:
            overall_score += 1
        elif "⚠️" in result["status"]:
            overall_score += 0.5
        
        print()
    
    # Print results
    print("=" * 60)
    print("📊 RESULTS SUMMARY")
    print("=" * 60)
    
    for name, result in results.items():
        print(f"{name:20} {result['status']}")
        print(f"{'':20} {result['details']}")
        print()
    
    # Overall assessment
    percentage = (overall_score / max_score) * 100
    
    if percentage >= 80:
        overall = "🎉 PRODUCTION READY"
        recommendation = "System is ready for production deployment"
    elif percentage >= 60:
        overall = "⚠️ NEEDS ATTENTION"
        recommendation = "Address warning items before production"
    else:
        overall = "❌ NOT READY"
        recommendation = "Significant issues must be resolved"
    
    print("=" * 60)
    print(f"OVERALL ASSESSMENT: {overall}")
    print(f"Readiness Score: {overall_score}/{max_score} ({percentage:.0f}%)")
    print(f"Recommendation: {recommendation}")
    print("=" * 60)

if __name__ == "__main__":
    try:
        generate_report()
    except KeyboardInterrupt:
        print("\n\nAssessment interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n\nAssessment failed: {e}")
        sys.exit(1)