# Endpoint Intelligence Agent - Deployment Script
# Usage: .\deploy_windows.ps1

$ErrorActionPreference = "Stop"

Write-Host "[*] Starting Deployment..." -ForegroundColor Cyan

# 1. Check Python
try {
    $pythonVersion = python --version 2>&1
    Write-Host "    Found Python: $pythonVersion" -ForegroundColor Green
} catch {
    Write-Error "Python is not installed or not in PATH. Please install Python 3.10+."
}

# 2. Create Virtual Environment
if (-not (Test-Path ".venv")) {
    Write-Host "[*] Creating virtual environment..." -ForegroundColor Cyan
    python -m venv .venv
} else {
    Write-Host "    Virtual environment already exists." -ForegroundColor Yellow
}

# 3. Install Dependencies
Write-Host "[*] Installing dependencies..." -ForegroundColor Cyan
& .\.venv\Scripts\pip install -r requirements.txt

# 4. Setup Directories
$dirs = @(
    "data\logs",
    "data\models",
    "data\integrity",
    "config\certs"
)

foreach ($dir in $dirs) {
    if (-not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir | Out-Null
        Write-Host "    Created directory: $dir" -ForegroundColor Green
    }
}

# 5. Setup Config
if (-not (Test-Path "config\config.yaml")) {
    if (Test-Path "config\config.template.yaml") {
        Copy-Item "config\config.template.yaml" "config\config.yaml"
        Write-Host "    Created config.yaml from template." -ForegroundColor Green
    } else {
        Write-Warning "config.template.yaml not found. Please create config\config.yaml manually."
    }
} else {
    Write-Host "    config.yaml already exists. Skipping." -ForegroundColor Yellow
}

# 6. Create Run Script
$runScript = @"
@echo off
call .venv\Scripts\activate
python src\endpoint_agent\agent.py
pause
"@
Set-Content "run_agent.bat" $runScript
Write-Host "    Created run_agent.bat" -ForegroundColor Green

Write-Host "[SUCCESS] Deployment preparation complete!" -ForegroundColor Green
Write-Host "To start the agent, run: .\run_agent.bat" -ForegroundColor Cyan
