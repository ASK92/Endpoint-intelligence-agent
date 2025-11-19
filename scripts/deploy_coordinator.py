"""
Production Deployment Script for Coordinator
Sets up secure coordinator with all security hardening.
"""

import os
import sys
import subprocess
from pathlib import Path
import secrets


def generate_secret_key() -> str:
    """Generate secure secret key for JWT"""
    return secrets.token_urlsafe(32)


def create_directories():
    """Create required directories with secure permissions"""
    directories = [
        "./data/coordinator/logs",
        "./data/coordinator/graphs",
        "./certs",
        "./config"
    ]
    
    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True, mode=0o700)
    
    print("✓ Created secure directories")


def generate_certificates():
    """Generate self-signed certificates for testing"""
    # In production, use proper CA-signed certificates
    
    if Path("./certs/server.pem").exists():
        print("✓ Certificates already exist")
        return
    
    commands = [
        # Generate private key
        "openssl genrsa -out ./certs/server-key.pem 4096",
        
        # Generate certificate
        "openssl req -new -x509 -key ./certs/server-key.pem -out ./certs/server.pem -days 365 -subj '/CN=coordinator.example.com'",
    ]
    
    for cmd in commands:
        subprocess.run(cmd, shell=True, check=True)
    
    # Set secure permissions
    os.chmod("./certs/server-key.pem", 0o400)
    os.chmod("./certs/server.pem", 0o444)
    
    print("✓ Generated certificates")


def create_env_file():
    """Create .env file with secure defaults"""
    env_path = Path(".env.coordinator")
    
    if env_path.exists():
        print("✓ .env file already exists")
        return
    
    secret_key = generate_secret_key()
    
    env_content = f"""# Coordinator Configuration
SECRET_KEY={secret_key}
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=5

# Database
DB_PATH=./data/coordinator/graph.db
LOG_PATH=./data/coordinator/audit.db

# Security
MAX_GRAPH_NODES=100000
MAX_QUERIES_PER_MINUTE=1000
RATE_LIMIT_EVENTS=100/minute

# Server
HOST=0.0.0.0
PORT=8443
SSL_KEYFILE=./certs/server-key.pem
SSL_CERTFILE=./certs/server.pem
"""
    
    env_path.write_text(env_content)
    os.chmod(env_path, 0o600)
    
    print("✓ Created .env file")


def install_dependencies():
    """Install Python dependencies"""
    print("Installing dependencies...")
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "-r", "requirements-coordinator.txt"],
        check=True
    )
    print("✓ Installed dependencies")


def main():
    """Main deployment function"""
    print("=" * 60)
    print("Deploying Endpoint Intelligence Coordinator")
    print("=" * 60)
    
    create_directories()
    generate_certificates()
    create_env_file()
    install_dependencies()
    
    print("\n" + "=" * 60)
    print("✓ Deployment complete!")
    print("=" * 60)
    print("\nTo start the coordinator:")
    print("  python -m endpoint_agent.coordinator.api.main")
    print("\nDefault admin credentials:")
    print("  Username: admin")
    print("  Password: ChangeMe123! (CHANGE THIS!)")
    print("\nAPI will be available at: https://localhost:8443")


if __name__ == "__main__":
    main()
