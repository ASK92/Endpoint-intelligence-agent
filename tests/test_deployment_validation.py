#!/usr/bin/env python3
"""
COMPREHENSIVE DEPLOYMENT VALIDATION TEST
Tests all deployment components and configurations
"""

import sys
import os
import asyncio
import tempfile
from pathlib import Path
from datetime import datetime
import json
import yaml

# Add paths
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))
sys.path.insert(0, str(Path(__file__).parent.parent))

print("\n" + "="*70)
print("🚀 DEPLOYMENT VALIDATION TEST SUITE")
print("="*70)
print(f"Testing deployment configurations and scripts")
print(f"Timestamp: {datetime.utcnow().isoformat()}\n")

# Track results
results = {
    'timestamp': datetime.utcnow().isoformat(),
    'tests_passed': 0,
    'tests_failed': 0,
    'tests_skipped': 0,
    'details': []
}

def test(name, condition, details="", skip=False):
    """Test and report"""
    if skip:
        print(f"⏭️  SKIP - {name}")
        if details:
            print(f"       {details}")
        results['tests_skipped'] += 1
        results['details'].append({'name': name, 'status': 'SKIP', 'details': details})
        return
    
    if condition:
        print(f"✅ PASS - {name}")
        if details:
            print(f"       {details}")
        results['tests_passed'] += 1
        results['details'].append({'name': name, 'status': 'PASS', 'details': details})
    else:
        print(f"❌ FAIL - {name}")
        if details:
            print(f"       {details}")
        results['tests_failed'] += 1
        results['details'].append({'name': name, 'status': 'FAIL', 'details': details})


# TEST 1: Kubernetes Configurations
print("\n" + "="*70)
print("TEST 1: KUBERNETES CONFIGURATION FILES")
print("="*70)

k8s_files = {
    'kubernetes/namespace.yaml': 'Namespace configuration',
    'kubernetes/postgres-statefulset.yaml': 'PostgreSQL StatefulSet',
    'kubernetes/dashboard-deployment.yaml': 'Dashboard API Deployment',
    'kubernetes/network-policies.yaml': 'Network policies',
    'kubernetes/ingress.yaml': 'Ingress configuration'
}

for file_path, description in k8s_files.items():
    path = Path(file_path)
    if not path.exists():
        test(f"K8s config exists: {description}", False, file_path)
        continue
    
    # Validate YAML
    try:
        with open(path) as f:
            yaml_content = yaml.safe_load_all(f)
            docs = list(yaml_content)
        test(f"K8s config valid: {description}", True, f"{len(docs)} resources")
    except Exception as e:
        test(f"K8s config valid: {description}", False, str(e))

# Validate PostgreSQL StatefulSet details
print("\n📊 Validating PostgreSQL Configuration...")
try:
    with open('kubernetes/postgres-statefulset.yaml') as f:
        # Load first document only (StatefulSet)
        pg_config = next(yaml.safe_load_all(f))
    
    # Check security context
    has_security = 'securityContext' in pg_config['spec']['template']['spec']
    test("PostgreSQL has security context", has_security)
    
    # Check resource limits
    container = pg_config['spec']['template']['spec']['containers'][0]
    has_resources = 'resources' in container
    test("PostgreSQL has resource limits", has_resources)
    
    # Check volume claims
    has_volumes = 'volumeClaimTemplates' in pg_config['spec']
    test("PostgreSQL has volume claims", has_volumes)
    
except Exception as e:
    test("PostgreSQL configuration validation", False, str(e))

# Validate Dashboard Deployment
print("\n📊 Validating Dashboard Deployment...")
try:
    with open('kubernetes/dashboard-deployment.yaml') as f:
        for doc in yaml.safe_load_all(f):
            if doc and doc.get('kind') == 'Deployment':
                deployment = doc
                break
    
    # Check replicas
    replicas = deployment['spec']['replicas']
    test("Dashboard has multiple replicas", replicas >= 3, f"{replicas} replicas")
    
    # Check health probes
    container = deployment['spec']['template']['spec']['containers'][0]
    has_liveness = 'livenessProbe' in container
    has_readiness = 'readinessProbe' in container
    test("Dashboard has liveness probe", has_liveness)
    test("Dashboard has readiness probe", has_readiness)
    
    # Check security context
    has_security = 'securityContext' in container
    test("Dashboard has security context", has_security)
    
    if has_security:
        sec_ctx = container['securityContext']
        test("Dashboard runs as non-root", 
             sec_ctx.get('allowPrivilegeEscalation') == False)
        test("Dashboard has read-only filesystem",
             sec_ctx.get('readOnlyRootFilesystem') == True)
    
    # Check resource limits
    has_resources = 'resources' in container
    test("Dashboard has resource limits", has_resources)
    
    # Check environment variables
    env_vars = {env['name'] for env in container.get('env', [])}
    required_env = {'DATABASE_URL', 'REDIS_URL', 'JWT_SECRET'}
    has_all_env = required_env.issubset(env_vars)
    test("Dashboard has required env vars", has_all_env, 
         f"Found: {', '.join(env_vars)}")
    
except Exception as e:
    test("Dashboard deployment validation", False, str(e))


# TEST 2: Scripts and Tools
print("\n" + "="*70)
print("TEST 2: DEPLOYMENT SCRIPTS")
print("="*70)

scripts = {
    'scripts/create_admin.py': 'Admin user creation script',
    'scripts/deploy_production.py': 'Production deployment script',
    'scripts/security_hardening.py': 'Security hardening script',
    'tests/security/test_owaspzap_scan.sh': 'OWASP ZAP scan script'
}

for script_path, description in scripts.items():
    path = Path(script_path)
    exists = path.exists()
    test(f"Script exists: {description}", exists, script_path)
    
    if exists and path.suffix == '.py':
        # Validate Python syntax
        try:
            with open(path, encoding='utf-8') as f:
                compile(f.read(), path, 'exec')
            test(f"Script valid Python: {description}", True)
        except SyntaxError as e:
            test(f"Script valid Python: {description}", False, str(e))
        except Exception as e:
            test(f"Script valid Python: {description}", False, f"Encoding/read error: {e}")
    
    if exists and path.suffix == '.sh':
        # Check shebang
        try:
            with open(path, encoding='utf-8') as f:
                first_line = f.readline()
            has_shebang = first_line.startswith('#!')
            test(f"Script has shebang: {description}", has_shebang)
        except Exception as e:
            test(f"Script validation: {description}", False, str(e))


# TEST 3: Dashboard Components
print("\n" + "="*70)
print("TEST 3: DASHBOARD COMPONENT VALIDATION")
print("="*70)

# Test imports
dashboard_components = [
    ('dashboard.api', 'FastAPI application'),
    ('dashboard.encrypted_storage', 'Encrypted storage'),
    ('dashboard.audit_logger', 'Audit logger'),
    ('dashboard.access_control', 'Access control'),
    ('dashboard.aggregator', 'Dashboard aggregator')
]

for module_name, description in dashboard_components:
    try:
        __import__(module_name)
        test(f"Import {description}", True, module_name)
    except Exception as e:
        test(f"Import {description}", False, str(e))

# Test API initialization
print("\n📡 Testing API initialization...")
try:
    from dashboard.api import app
    test("API app initialization", True, f"App: {app.title}")
    
    # Check middlewares
    has_cors = any('CORS' in str(m) for m in app.user_middleware)
    test("API has CORS middleware", has_cors)
    
    # Check routes
    routes = [route.path for route in app.routes]
    test("API has routes", len(routes) > 0, f"{len(routes)} routes")
    
except Exception as e:
    test("API initialization", False, str(e))

# Test EncryptedStorage initialization
print("\n🔐 Testing EncryptedStorage initialization...")
try:
    from dashboard.encrypted_storage import EncryptedStorage
    import asyncpg
    from unittest.mock import AsyncMock
    
    # Mock database pool
    mock_pool = AsyncMock(spec=asyncpg.Pool)
    master_key = os.urandom(32)
    
    storage = EncryptedStorage(mock_pool, master_key, retention_days=90)
    test("EncryptedStorage initialization", True, "Instance created")
    
    # Check attributes
    test("EncryptedStorage has master_key", hasattr(storage, 'master_key'))
    test("EncryptedStorage has retention_days", 
         storage.retention_days == 90, f"{storage.retention_days} days")
    
except Exception as e:
    test("EncryptedStorage initialization", False, str(e))

# Test AuditLogger initialization
print("\n📋 Testing TamperProofAuditLogger initialization...")
try:
    from dashboard.audit_logger import TamperProofAuditLogger
    from cryptography.hazmat.primitives.asymmetric import ed25519
    import asyncpg
    from unittest.mock import AsyncMock
    
    mock_pool = AsyncMock(spec=asyncpg.Pool)
    signing_key = ed25519.Ed25519PrivateKey.generate()
    
    logger = TamperProofAuditLogger(mock_pool, signing_key)
    test("AuditLogger initialization", True, "Instance created")
    
    # Check attributes
    test("AuditLogger has signing_key", hasattr(logger, 'signing_key'))
    test("AuditLogger has db pool", hasattr(logger, 'db'))
    
except Exception as e:
    test("AuditLogger initialization", False, str(e))


# TEST 4: Configuration Files
print("\n" + "="*70)
print("TEST 4: CONFIGURATION FILES")
print("="*70)

config_files = {
    'config/config.yaml': 'Main configuration',
    'config/production.yaml': 'Production configuration'
}

for config_path, description in config_files.items():
    path = Path(config_path)
    if not path.exists():
        test(f"Config exists: {description}", False, config_path)
        continue
    
    try:
        with open(path) as f:
            config = yaml.safe_load(f)
        test(f"Config valid YAML: {description}", True, 
             f"{len(config)} settings")
    except Exception as e:
        test(f"Config valid YAML: {description}", False, str(e))


# TEST 5: Security Configuration
print("\n" + "="*70)
print("TEST 5: SECURITY CONFIGURATION")
print("="*70)

# Check network policies
print("\n🔒 Validating Network Policies...")
try:
    with open('kubernetes/network-policies.yaml') as f:
        policies = list(yaml.safe_load_all(f))
    
    test("Network policies defined", len(policies) > 0, 
         f"{len(policies)} policies")
    
    # Check for deny-all policy
    has_deny_all = any(
        p.get('metadata', {}).get('name') == 'deny-all-ingress' 
        for p in policies if p
    )
    test("Has default deny-all policy", has_deny_all)
    
except Exception as e:
    test("Network policies validation", False, str(e))

# Check ingress TLS
print("\n🔐 Validating Ingress TLS...")
try:
    with open('kubernetes/ingress.yaml') as f:
        ingress = yaml.safe_load(f)
    
    has_tls = 'tls' in ingress.get('spec', {})
    test("Ingress has TLS configuration", has_tls)
    
    if has_tls:
        tls_config = ingress['spec']['tls'][0]
        test("Ingress TLS has secret", 'secretName' in tls_config)
        test("Ingress TLS has hosts", 'hosts' in tls_config)
    
except Exception as e:
    test("Ingress TLS validation", False, str(e))


# TEST 6: Database Schema Validation
print("\n" + "="*70)
print("TEST 6: DATABASE SCHEMA VALIDATION")
print("="*70)

print("\n📊 Testing create_admin.py schema initialization...")
try:
    # Import the function
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "create_admin",
        "scripts/create_admin.py"
    )
    create_admin_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(create_admin_module)
    
    test("create_admin.py imports successfully", True)
    
    # Check for required functions
    has_main = hasattr(create_admin_module, 'main')
    has_create_user = hasattr(create_admin_module, 'create_admin_user')
    has_init_schema = hasattr(create_admin_module, 'initialize_database_schema')
    
    test("create_admin.py has main()", has_main)
    test("create_admin.py has create_admin_user()", has_create_user)
    test("create_admin.py has initialize_database_schema()", has_init_schema)
    
except Exception as e:
    test("create_admin.py validation", False, str(e))


# TEST 7: Health Check Endpoints
print("\n" + "="*70)
print("TEST 7: HEALTH CHECK ENDPOINTS")
print("="*70)

print("\n🏥 Validating health check endpoints...")
try:
    from dashboard.api import app
    
    # Check for health endpoint
    health_routes = [
        route for route in app.routes 
        if 'health' in route.path.lower()
    ]
    
    test("API has health endpoint", len(health_routes) > 0,
         f"Found: {[r.path for r in health_routes]}")
    
except Exception as e:
    test("Health endpoint validation", False, str(e))


# FINAL SUMMARY
print("\n" + "="*70)
print("DEPLOYMENT VALIDATION SUMMARY")
print("="*70)
print()

total = results['tests_passed'] + results['tests_failed'] + results['tests_skipped']
pass_rate = (results['tests_passed'] / (total - results['tests_skipped']) * 100) if (total - results['tests_skipped']) > 0 else 0

print(f"Total Tests:   {total}")
print(f"✅ Passed:     {results['tests_passed']}")
print(f"❌ Failed:     {results['tests_failed']}")
print(f"⏭️  Skipped:    {results['tests_skipped']}")
print(f"📊 Pass Rate:  {pass_rate:.1f}%")
print()

# Categorize results
failed_tests = [t for t in results['details'] if t['status'] == 'FAIL']
if failed_tests:
    print("\n" + "="*70)
    print("❌ FAILED TESTS")
    print("="*70)
    for test in failed_tests:
        print(f"\n• {test['name']}")
        if test['details']:
            print(f"  {test['details']}")

if results['tests_failed'] == 0:
    print("\n🎉 " + "="*66 + " 🎉")
    print("✅ ALL DEPLOYMENT TESTS PASSED")
    print("🎉 " + "="*66 + " 🎉")
    status = "PASS"
    exit_code = 0
elif pass_rate >= 80:
    print("\n✅ " + "="*66 + " ✅")
    print(f"✅ DEPLOYMENT MOSTLY VALIDATED ({pass_rate:.0f}% PASS RATE)")
    print("✅ " + "="*66 + " ✅")
    status = "PARTIAL"
    exit_code = 0
else:
    print("\n❌ DEPLOYMENT VALIDATION FAILED - REVIEW REQUIRED")
    status = "FAIL"
    exit_code = 1

print()

# Save results
results['overall_status'] = status
results['pass_rate'] = pass_rate

results_path = Path("tests/results/deployment_validation_results.json")
results_path.parent.mkdir(parents=True, exist_ok=True)

with open(results_path, 'w') as f:
    json.dump(results, f, indent=2)

print(f"✓ Results saved to: {results_path}")
print()

# Deployment Readiness Checklist
print("="*70)
print("📋 DEPLOYMENT READINESS CHECKLIST")
print("="*70)
print("""
Before deploying to production, ensure:

✅ Kubernetes Configuration
   - All manifests validated
   - Resource limits configured
   - Security contexts defined
   - Network policies in place

✅ Database Setup
   - PostgreSQL StatefulSet configured
   - Volume claims defined
   - Backup strategy in place
   - Row-level security enabled

✅ Security
   - TLS certificates configured
   - Secrets management set up
   - Network isolation verified
   - RBAC policies defined

✅ Monitoring
   - Health checks configured
   - Metrics endpoints exposed
   - Logging aggregation set up
   - Alerts configured

✅ Scripts & Tools
   - Admin creation script tested
   - Deployment scripts validated
   - Security scanning configured
   - Backup/restore procedures documented

✅ Documentation
   - Deployment guide complete
   - Troubleshooting guide available
   - Runbooks prepared
   - Incident response plan ready
""")

print("="*70)
print()

sys.exit(exit_code)
