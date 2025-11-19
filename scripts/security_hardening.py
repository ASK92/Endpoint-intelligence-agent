#!/usr/bin/env python3
"""
Security Hardening Script
Implements production-ready security configurations
"""

import os
import sys
from pathlib import Path
import subprocess
import secrets
import base64
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
import datetime
import ipaddress

def generate_production_keys():
    """Generate production-ready Ed25519 key pairs"""
    print("🔐 Generating production Ed25519 key pairs...")
    
    keys_dir = Path("./data/keys")
    keys_dir.mkdir(parents=True, exist_ok=True)
    
    # Generate private key
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    
    # Serialize private key with encryption
    password = secrets.token_bytes(32)
    
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password)
    )
    
    # Serialize public key
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    # Save keys with secure permissions
    private_key_path = keys_dir / "ed25519_private.pem"
    public_key_path = keys_dir / "ed25519_public.pem"
    password_path = keys_dir / "key_password.txt"
    
    # Write files with restricted permissions
    with open(private_key_path, 'wb') as f:
        f.write(private_pem)
    os.chmod(private_key_path, 0o600)  # Owner read/write only
    
    with open(public_key_path, 'wb') as f:
        f.write(public_pem)
    os.chmod(public_key_path, 0o644)  # Owner read/write, others read
    
    with open(password_path, 'wb') as f:
        f.write(base64.b64encode(password))
    os.chmod(password_path, 0o600)  # Owner read/write only
    
    print(f"✅ Keys generated:")
    print(f"   Private key: {private_key_path} (600)")
    print(f"   Public key: {public_key_path} (644)")
    print(f"   Password: {password_path} (600)")

def generate_self_signed_cert():
    """Generate self-signed X.509 certificate for testing"""
    print("📜 Generating self-signed X.509 certificate...")
    
    certs_dir = Path("./data/certs")
    certs_dir.mkdir(parents=True, exist_ok=True)
    
    # Generate RSA key pair for certificates (Ed25519 not widely supported for X.509)
    from cryptography.hazmat.primitives.asymmetric import rsa
    
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # Create certificate
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "CA"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "San Francisco"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Anomaly Detection System"),
        x509.NameAttribute(NameOID.COMMON_NAME, "endpoint-agent"),
    ])
    
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=90)  # 90-day validity
    ).add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.DNSName("endpoint-agent"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]),
        critical=False,
    ).sign(private_key, hashes.SHA256())
    
    # Save certificate and key
    cert_path = certs_dir / "agent.crt"
    key_path = certs_dir / "agent.key"
    
    with open(cert_path, 'wb') as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    os.chmod(cert_path, 0o644)
    
    with open(key_path, 'wb') as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    os.chmod(key_path, 0o600)
    
    print(f"✅ Certificate generated:")
    print(f"   Certificate: {cert_path} (644)")
    print(f"   Private key: {key_path} (600)")
    print(f"   Validity: 90 days")

def create_secure_directories():
    """Create directory structure with secure permissions"""
    print("📁 Creating secure directory structure...")
    
    directories = [
        ("./data", 0o755),
        ("./data/keys", 0o700),
        ("./data/certs", 0o755),
        ("./data/logs", 0o755),
        ("./data/models", 0o755),
        ("./data/temp", 0o755),
    ]
    
    for dir_path, mode in directories:
        path = Path(dir_path)
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, mode)
        print(f"   {dir_path} ({oct(mode)})")

def generate_jwt_secret():
    """Generate secure JWT signing secret"""
    print("🔑 Generating JWT signing secret...")
    
    # Generate 256-bit secret
    secret = secrets.token_bytes(32)
    secret_path = Path("./data/keys/jwt_secret.key")
    
    with open(secret_path, 'wb') as f:
        f.write(base64.b64encode(secret))
    os.chmod(secret_path, 0o600)
    
    print(f"✅ JWT secret generated: {secret_path} (600)")
    print(f"   Length: 256 bits")

def create_production_config():
    """Create production-hardened configuration"""
    print("⚙️ Creating production configuration...")
    
    config_content = """# Production Security Configuration
security:
  # Cryptographic Settings
  enable_ed25519_signing: true
  enable_event_attestation: true
  enable_merkle_trees: true
  encrypt_local_storage: true
  use_hardware_keys: false  # Set to true with HSM integration
  aes_key_size: 256
  pbkdf2_iterations: 600000  # Increased for production
  
  # Network Security
  enforce_mtls: true
  tls_minimum_version: "TLSv1.3"
  enable_certificate_pinning: true
  certificate_fingerprint: ""  # Set with production coordinator
  
  # Authentication
  jwt_expiry_minutes: 5
  jwt_algorithm: "EdDSA"  # Using Ed25519 for JWT
  max_requests_per_minute: 100  # Increased for production
  
  # Audit & Logging
  tamper_proof_logging: true
  log_all_security_events: true
  verify_log_integrity_on_startup: true
  log_retention_days: 90
  
  # Agent Security
  verify_agent_integrity: true
  enable_anti_debugging: true
  check_integrity_interval_seconds: 1800  # 30 minutes
  
  # Performance
  isolation_forest_contamination: 0.001  # Stricter anomaly detection
  event_buffer_size: 1000  # Increased buffer
  collection_interval_seconds: 10  # More frequent collection
  max_model_versions: 10
  
  # File Security
  secure_delete_temp_files: true
  file_permissions_mask: 0o077  # Restrictive permissions
  
# Network Configuration
network:
  coordinator_url: "https://coordinator.example.com:8443"
  connect_timeout_seconds: 30
  read_timeout_seconds: 60
  max_retries: 3
  retry_backoff_factor: 2.0
  
# Paths (use absolute paths in production)
paths:
  data_directory: "./data"
  log_directory: "./data/logs"
  model_directory: "./data/models"
  cert_directory: "./data/certs"
  key_directory: "./data/keys"
  temp_directory: "./data/temp"

# Monitoring
monitoring:
  enable_metrics: true
  metrics_port: 9090
  health_check_port: 8080
  log_level: "INFO"  # Use "DEBUG" for troubleshooting only
"""
    
    config_path = Path("./config/production.yaml")
    config_path.parent.mkdir(exist_ok=True)
    
    with open(config_path, 'w') as f:
        f.write(config_content)
    os.chmod(config_path, 0o644)
    
    print(f"✅ Production config created: {config_path}")

def create_systemd_service():
    """Create systemd service file for production deployment"""
    print("🔧 Creating systemd service file...")
    
    service_content = """[Unit]
Description=Anomaly Detection System - Endpoint Intelligence Agent
After=network.target
Wants=network.target

[Service]
Type=simple
User=anomaly-agent
Group=anomaly-agent
WorkingDirectory=/opt/anomaly-detection-system
Environment=PYTHONPATH=/opt/anomaly-detection-system/src
ExecStart=/opt/anomaly-detection-system/venv/bin/python scripts/run_agent.py --config /opt/anomaly-detection-system/config/production.yaml
ExecReload=/bin/kill -HUP $MAINPID
KillMode=mixed
Restart=always
RestartSec=10

# Security Settings
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/anomaly-detection-system/data
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictRealtime=true
RestrictSUIDSGID=true

# Resource Limits
LimitNOFILE=65536
LimitNPROC=32768
MemoryMax=2G
CPUQuota=200%

[Install]
WantedBy=multi-user.target
"""
    
    service_path = Path("./scripts/anomaly-agent.service")
    with open(service_path, 'w') as f:
        f.write(service_content)
    
    print(f"✅ Systemd service created: {service_path}")
    print("   Copy to /etc/systemd/system/ and run:")
    print("   sudo systemctl daemon-reload")
    print("   sudo systemctl enable anomaly-agent")

def main():
    """Main hardening process"""
    print("=" * 60)
    print("🛡️ SECURITY HARDENING - ANOMALY DETECTION SYSTEM")
    print("=" * 60)
    print()
    
    try:
        # Create secure directory structure
        create_secure_directories()
        print()
        
        # Generate cryptographic materials
        generate_production_keys()
        print()
        
        generate_self_signed_cert()
        print()
        
        generate_jwt_secret()
        print()
        
        # Create configurations
        create_production_config()
        print()
        
        create_systemd_service()
        print()
        
        print("=" * 60)
        print("✅ SECURITY HARDENING COMPLETE")
        print("=" * 60)
        print()
        print("🔐 Generated Security Assets:")
        print("   • Ed25519 key pair for event signing")
        print("   • X.509 certificate for mTLS (90-day validity)")
        print("   • JWT signing secret (256-bit)")
        print("   • Production configuration file")
        print("   • Systemd service definition")
        print()
        print("📋 Next Steps:")
        print("   1. Review generated configuration")
        print("   2. Update coordinator_url in production.yaml")
        print("   3. Integrate with HSM for key storage")
        print("   4. Set up certificate authority for production certs")
        print("   5. Configure monitoring and alerting")
        print()
        print("⚠️  Security Notes:")
        print("   • Keep private keys secure (600 permissions)")
        print("   • Rotate certificates every 90 days")
        print("   • Monitor for integrity check failures")
        print("   • Use hardware security modules in production")
        
    except Exception as e:
        print(f"❌ Hardening failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()