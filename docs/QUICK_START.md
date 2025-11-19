# 🚀 QUICK START GUIDE - Manual Commands

## Start the System (3 Simple Steps)

### Step 1: Start Backend API (Keep this terminal open)
```powershell
cd "c:\Users\ask92\Anomaly Detection System\Endpoint-intelligence-agent\dashboard"
python -c "import uvicorn; uvicorn.run('api_local:app', host='0.0.0.0', port=8001, reload=True)"
```

**Wait for:** "✅ Database connected - 10 anomalies in database"

---

### Step 2: Start Frontend (In a NEW terminal, keep it open)
```powershell
cd "c:\Users\ask92\Anomaly Detection System\Endpoint-intelligence-agent\dashboard\frontend"
npm start
```

**Wait for:** "Compiled successfully!" and "Local: http://localhost:3000"

---

### Step 3: Open Browser
```
http://localhost:3000
```

---

## ✅ Verify Everything is Working

### Test Backend (Run this anytime)
```powershell
Invoke-WebRequest -Uri "http://localhost:8001/health" | ConvertFrom-Json
```
**Expected:** `{"status":"healthy","database":"connected",...}`

### Test Frontend
Open: http://localhost:3000
**Expected:** Dashboard with purple header and anomaly table

### Test API Data
```powershell
(Invoke-WebRequest -Uri "http://localhost:8001/api/v1/anomalies" `
  -Method POST `
  -ContentType "application/json" `
  -Body '{"limit":100,"severity":["critical","high"]}').Content | ConvertFrom-Json
```
**Expected:** JSON with 8 anomalies

---

## 🐛 If Frontend Won't Start

### Option 1: Kill and Restart
```powershell
# Kill all Node processes
Get-Process -Name node -ErrorAction SilentlyContinue | Stop-Process -Force

# Start fresh
cd "c:\Users\ask92\Anomaly Detection System\Endpoint-intelligence-agent\dashboard\frontend"
npm start
```

### Option 2: Use Different Port
```powershell
# Set port 3001 instead
$env:PORT=3001
npm start
```
Then open: http://localhost:3001

### Option 3: Build and Serve Static
```powershell
cd "c:\Users\ask92\Anomaly Detection System\Endpoint-intelligence-agent\dashboard\frontend"

# Build production version
npm run build

# Serve with Python
cd build
python -m http.server 3000
```
Then open: http://localhost:3000

---

## 📋 Current Configuration

- **Backend API**: http://localhost:8001
- **Frontend**: http://localhost:3000  
- **Database**: PostgreSQL on localhost:5432 (Docker container)
- **Sample Data**: 10 anomalies (4 critical, 4 high, 2 medium)

---

## 🎯 Expected Result

When working, you should see:

```
┌─────────────────────────────────────────────┐
│ Endpoint Intelligence - Anomaly Detection   │
│ Real-time monitoring and analysis...        │
├─────────────────────────────────────────────┤
│                                             │
│  Recent Anomalies                           │
│                                             │
│  Time     Endpoint  Type        Severity    │
│  ────────────────────────────────────────  │
│  5m ago   ep-002    Malware     CRITICAL   │
│  10m ago  ep-007    DNS Tunnel  HIGH       │
│  15m ago  ep-005    Lateral Mv  HIGH       │
│  ...                                        │
│                                             │
└─────────────────────────────────────────────┘
```

---

## 💡 Pro Tip

Keep TWO PowerShell terminals open:
- **Terminal 1**: Backend (don't close)
- **Terminal 2**: Frontend (don't close)

Then just leave them running in the background!
