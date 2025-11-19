#!/bin/bash
# OWASP ZAP Security Scan
# Runs automated security scanning against dashboard API

set -e

echo "Starting OWASP ZAP security scan..."

# Start dashboard API in background
echo "Starting dashboard API..."
python -m uvicorn dashboard.api:app --host 0.0.0.0 --port 8000 &
API_PID=$!

# Wait for API to start
sleep 5

# Run ZAP scan
echo "Running ZAP scan..."
docker run --rm --network=host \
  -v $(pwd)/zap-reports:/zap/wrk/:rw \
  -t owasp/zap2docker-stable \
  zap-baseline.py \
  -t http://localhost:8000 \
  -r zap-report.html \
  -J zap-report.json \
  -w zap-report.md \
  -a

# Kill API
kill $API_PID

echo "ZAP scan complete. Report saved to zap-reports/"

# Check for high/medium vulnerabilities
CRITICAL=$(jq '.site[0].alerts[] | select(.riskcode == "3")' zap-reports/zap-report.json | wc -l)
HIGH=$(jq '.site[0].alerts[] | select(.riskcode == "2")' zap-reports/zap-report.json | wc -l)

echo "Critical vulnerabilities: $CRITICAL"
echo "High vulnerabilities: $HIGH"

if [ $CRITICAL -gt 0 ] || [ $HIGH -gt 0 ]; then
  echo " Security scan failed: Found critical/high vulnerabilities"
  exit 1
else
  echo " Security scan passed"
  exit 0
fi
