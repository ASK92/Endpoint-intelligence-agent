#!/usr/bin/env python3
"""
Production Deployment Script
Automates the complete deployment process for the Anomaly Detection System
"""

import os
import sys
import subprocess
import shutil
from pathlib import Path
import argparse
import yaml
import time
import socket
import ssl
import requests
from typing import Dict, List, Tuple

class DeploymentAutomator:
    def __init__(self, config_path: str = "config/production.yaml"):
        self.config_path = config_path
        self.deployment_root = Path("/opt/anomaly-detection-system")
        self.service_user = "anomaly-agent"
        self.service_group = "anomaly-agent"
        
    def load_config(self) -> Dict:
        """Load deployment configuration"""
        try:
            with open(self.config_path, 'r') as f:
                return yaml.safe_load(f)
        except Exception as e:
            print(f"❌ Failed to load config: {e}")
            sys.exit(1)
    
    def check_prerequisites(self) -> bool:
        """Check system prerequisites for deployment"""
        print("🔍 Checking deployment prerequisites...")
        
        checks = []
        
        # Check if running as root
        if os.geteuid() != 0:
            checks.append(("Root privileges", False, "Run with sudo"))
        else:
            checks.append(("Root privileges", True, ""))
        
        # Check Python version
        python_version = sys.version_info
        if python_version >= (3, 8):
            checks.append(("Python 3.8+", True, f"Python {python_version.major}.{python_version.minor}"))
        else:
            checks.append(("Python 3.8+", False, f"Found Python {python_version.major}.{python_version.minor}"))
        
        # Check systemctl availability
        try:
            subprocess.run(["systemctl", "--version"], capture_output=True, check=True)
            checks.append(("systemctl", True, "systemd available"))
        except:
            checks.append(("systemctl", False, "systemd not available"))
        
        # Check disk space (need at least 1GB)
        disk_usage = shutil.disk_usage("/")
        free_gb = disk_usage.free / (1024**3)
        if free_gb >= 1.0:
            checks.append(("Disk space", True, f"{free_gb:.1f}GB free"))
        else:
            checks.append(("Disk space", False, f"Only {free_gb:.1f}GB free, need 1GB"))
        
        # Print results
        all_passed = True
        for name, passed, details in checks:
            status = "✅" if passed else "❌"
            print(f"   {status} {name}: {details}")
            if not passed:
                all_passed = False
        
        return all_passed
    
    def create_service_user(self):
        """Create dedicated service user"""
        print("👤 Creating service user...")
        
        try:
            # Check if user exists
            subprocess.run(["id", self.service_user], capture_output=True, check=True)
            print(f"   ✅ User {self.service_user} already exists")
        except subprocess.CalledProcessError:
            # Create user
            subprocess.run([
                "useradd", "--system", "--home-dir", str(self.deployment_root),
                "--shell", "/usr/sbin/nologin", "--create-home",
                self.service_user
            ], check=True)
            print(f"   ✅ Created user {self.service_user}")
    
    def setup_deployment_directory(self):
        """Set up deployment directory structure"""
        print("📁 Setting up deployment directory...")
        
        # Create directory structure
        directories = [
            self.deployment_root,
            self.deployment_root / "src",
            self.deployment_root / "config",
            self.deployment_root / "scripts",
            self.deployment_root / "data",
            self.deployment_root / "data/logs",
            self.deployment_root / "data/keys",
            self.deployment_root / "data/certs",
            self.deployment_root / "data/models",
            self.deployment_root / "data/temp",
            self.deployment_root / "venv",
        ]
        
        for directory in directories:
            directory.mkdir(parents=True, exist_ok=True)
            print(f"   📁 {directory}")
        
        # Copy source code
        current_dir = Path.cwd()
        
        # Copy src directory
        if (current_dir / "src").exists():
            shutil.copytree(current_dir / "src", self.deployment_root / "src", 
                          dirs_exist_ok=True)
            print("   📄 Copied source code")
        
        # Copy config
        if (current_dir / "config").exists():
            shutil.copytree(current_dir / "config", self.deployment_root / "config",
                          dirs_exist_ok=True)
            print("   ⚙️ Copied configuration")
        
        # Copy scripts
        if (current_dir / "scripts").exists():
            shutil.copytree(current_dir / "scripts", self.deployment_root / "scripts",
                          dirs_exist_ok=True)
            print("   📜 Copied scripts")
        
        # Copy requirements
        for req_file in ["requirements.txt", "requirements-dev.txt", "pyproject.toml", "setup.py"]:
            src_file = current_dir / req_file
            if src_file.exists():
                shutil.copy2(src_file, self.deployment_root / req_file)
                print(f"   📋 Copied {req_file}")
    
    def setup_python_environment(self):
        """Set up Python virtual environment"""
        print("🐍 Setting up Python environment...")
        
        venv_path = self.deployment_root / "venv"
        
        # Create virtual environment
        subprocess.run([
            sys.executable, "-m", "venv", str(venv_path)
        ], check=True)
        print("   ✅ Created virtual environment")
        
        # Install requirements
        pip_path = venv_path / "bin" / "pip"
        requirements_path = self.deployment_root / "requirements.txt"
        
        if requirements_path.exists():
            subprocess.run([
                str(pip_path), "install", "-r", str(requirements_path)
            ], check=True)
            print("   ✅ Installed requirements")
        
        # Install package in development mode
        setup_py = self.deployment_root / "setup.py"
        if setup_py.exists():
            subprocess.run([
                str(pip_path), "install", "-e", "."
            ], cwd=str(self.deployment_root), check=True)
            print("   ✅ Installed package")
    
    def set_permissions(self):
        """Set secure file permissions"""
        print("🔒 Setting file permissions...")
        
        # Change ownership
        shutil.chown(str(self.deployment_root), self.service_user, self.service_group)
        
        # Set directory permissions
        for root, dirs, files in os.walk(str(self.deployment_root)):
            # Set directory permissions
            os.chmod(root, 0o755)
            
            # Set file permissions
            for file in files:
                file_path = os.path.join(root, file)
                if file_path.endswith(('.key', '.pem', 'password.txt')):
                    os.chmod(file_path, 0o600)  # Private keys
                elif file_path.endswith('.py'):
                    os.chmod(file_path, 0o755)  # Executable scripts
                else:
                    os.chmod(file_path, 0o644)  # Regular files
        
        # Recursively change ownership
        subprocess.run([
            "chown", "-R", f"{self.service_user}:{self.service_group}",
            str(self.deployment_root)
        ], check=True)
        
        print(f"   ✅ Set ownership to {self.service_user}:{self.service_group}")
    
    def install_systemd_service(self):
        """Install systemd service"""
        print("🔧 Installing systemd service...")
        
        service_source = self.deployment_root / "scripts" / "anomaly-agent.service"
        service_dest = Path("/etc/systemd/system/anomaly-agent.service")
        
        if service_source.exists():
            shutil.copy2(service_source, service_dest)
            os.chmod(service_dest, 0o644)
            
            # Reload systemd
            subprocess.run(["systemctl", "daemon-reload"], check=True)
            
            # Enable service
            subprocess.run(["systemctl", "enable", "anomaly-agent"], check=True)
            
            print("   ✅ Installed and enabled systemd service")
        else:
            print("   ⚠️ Service file not found, skipping")
    
    def run_security_hardening(self):
        """Run security hardening script"""
        print("🛡️ Running security hardening...")
        
        hardening_script = self.deployment_root / "scripts" / "security_hardening.py"
        python_path = self.deployment_root / "venv" / "bin" / "python"
        
        if hardening_script.exists():
            subprocess.run([
                str(python_path), str(hardening_script)
            ], cwd=str(self.deployment_root), check=True)
            print("   ✅ Security hardening completed")
        else:
            print("   ⚠️ Security hardening script not found")
    
    def validate_deployment(self) -> bool:
        """Validate the deployment"""
        print("✅ Validating deployment...")
        
        validations = []
        
        # Check service file
        service_file = Path("/etc/systemd/system/anomaly-agent.service")
        validations.append(("Service file", service_file.exists()))
        
        # Check Python environment
        python_path = self.deployment_root / "venv" / "bin" / "python"
        validations.append(("Python environment", python_path.exists()))
        
        # Check configuration
        config_path = self.deployment_root / "config" / "production.yaml"
        validations.append(("Configuration", config_path.exists()))
        
        # Check source code
        main_module = self.deployment_root / "src" / "endpoint_agent" / "agent.py"
        validations.append(("Source code", main_module.exists()))
        
        # Check permissions
        try:
            stat_info = os.stat(str(self.deployment_root))
            import pwd
            owner = pwd.getpwuid(stat_info.st_uid).pw_name
            validations.append(("Ownership", owner == self.service_user))
        except:
            validations.append(("Ownership", False))
        
        # Print results
        all_valid = True
        for name, valid in validations:
            status = "✅" if valid else "❌"
            print(f"   {status} {name}")
            if not valid:
                all_valid = False
        
        return all_valid
    
    def deploy(self, skip_hardening: bool = False):
        """Run complete deployment process"""
        print("=" * 60)
        print("🚀 PRODUCTION DEPLOYMENT - ANOMALY DETECTION SYSTEM")
        print("=" * 60)
        print()
        
        steps = [
            ("Prerequisites", self.check_prerequisites),
            ("Service User", lambda: self.create_service_user() or True),
            ("Directory Setup", lambda: self.setup_deployment_directory() or True),
            ("Python Environment", lambda: self.setup_python_environment() or True),
            ("File Permissions", lambda: self.set_permissions() or True),
            ("Systemd Service", lambda: self.install_systemd_service() or True),
        ]
        
        if not skip_hardening:
            steps.append(("Security Hardening", lambda: self.run_security_hardening() or True))
        
        steps.append(("Validation", self.validate_deployment))
        
        for step_name, step_func in steps:
            print(f"📋 {step_name}...")
            try:
                if not step_func():
                    print(f"❌ {step_name} failed!")
                    return False
                print()
            except Exception as e:
                print(f"❌ {step_name} failed: {e}")
                return False
        
        print("=" * 60)
        print("✅ DEPLOYMENT SUCCESSFUL")
        print("=" * 60)
        print()
        print("🎯 Next Steps:")
        print("   1. Review configuration in /opt/anomaly-detection-system/config/")
        print("   2. Start the service: sudo systemctl start anomaly-agent")
        print("   3. Check service status: sudo systemctl status anomaly-agent")
        print("   4. View logs: sudo journalctl -u anomaly-agent -f")
        print("   5. Configure coordinator URL in production.yaml")
        print()
        print("🔧 Service Management:")
        print("   • Start:   sudo systemctl start anomaly-agent")
        print("   • Stop:    sudo systemctl stop anomaly-agent")
        print("   • Restart: sudo systemctl restart anomaly-agent")
        print("   • Logs:    sudo journalctl -u anomaly-agent")
        
        return True

def main():
    parser = argparse.ArgumentParser(description="Deploy Anomaly Detection System")
    parser.add_argument("--config", default="config/production.yaml",
                      help="Configuration file path")
    parser.add_argument("--skip-hardening", action="store_true",
                      help="Skip security hardening step")
    
    args = parser.parse_args()
    
    deployer = DeploymentAutomator(args.config)
    success = deployer.deploy(skip_hardening=args.skip_hardening)
    
    sys.exit(0 if success else 1)

if __name__ == "__main__":
    main()