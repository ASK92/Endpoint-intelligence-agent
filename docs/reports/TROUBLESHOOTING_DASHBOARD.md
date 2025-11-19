# 🔧 Dashboard Troubleshooting Guide

## Issue: Network Error on Dashboard

### ✅ What I Fixed

**Problem**: Frontend was making GET request but backend expects POST request

**Solution**: Updated `src/services/api.ts` line 133:
```typescript
// BEFORE (wrong)
const response = await this.client.get('/api/v1/anomalies', {
  params: filters,
});

// AFTER (correct)
const response = await this.client.post('/api/v1/anomalies', filters);
```

---

## 🔍 Verification Steps

### 1. Check Backend is Running
```bash
# Should return: {"status":"healthy","database":"connected","timestamp":"..."}
Invoke-WebRequest -Uri "http://localhost:8001/health" -Method GET
```

**Expected**: Status 200, "healthy" response  
**If Failed**: Restart backend:
```bash
cd "c:\Users\ask92\Anomaly Detection System\Endpoint-intelligence-agent\dashboard"
python -c "import uvicorn; uvicorn.run('api_local:app', host='0.0.0.0', port=8001, log_level='info')"
```

---

### 2. Check Database is Running
```bash
docker ps | Select-String "anomaly-postgres"
```

**Expected**: Container running on port 5432  
**If Failed**: Start database:
```bash
docker start anomaly-postgres
# OR if not exists:
docker run --name anomaly-postgres -e POSTGRES_PASSWORD=demo123 -e POSTGRES_USER=anomaly_user -e POSTGRES_DB=anomaly_detection -p 5432:5432 -d postgres:15
```

---

### 3. Test Backend API Directly
```powershell
Invoke-WebRequest -Uri "http://localhost:8001/api/v1/anomalies" `
  -Method POST `
  -ContentType "application/json" `
  -Body '{"limit":100,"severity":["critical","high"]}' | ConvertFrom-Json
```

**Expected**: JSON with "anomalies" array containing 8 items  
**If Failed**: Check backend logs in terminal

---

### 4. Check Frontend Environment
```bash
# View .env.local file
Get-Content "c:\Users\ask92\Anomaly Detection System\Endpoint-intelligence-agent\dashboard\frontend\.env.local"
```

**Expected**: `REACT_APP_API_URL=http://localhost:8001`  
**If Wrong**: Update the file and restart frontend

---

### 5. Restart Frontend (if needed)
```bash
# Stop all Node processes
Get-Process node | Stop-Process -Force

# Start frontend
cd "c:\Users\ask92\Anomaly Detection System\Endpoint-intelligence-agent\dashboard\frontend"
npm start
```

**Expected**: "Compiled successfully!" at http://localhost:3000

---

### 6. Hard Refresh Browser
- Press `Ctrl + Shift + R` (Windows)
- Or `Ctrl + F5`
- Or clear browser cache

---

## 🎯 Quick Check: All Systems Status

### Backend Health Check
```powershell
Invoke-WebRequest -Uri "http://localhost:8001/health"
```
✅ Should return: `{"status":"healthy",...}`

### Frontend Check
Open: http://localhost:3000  
✅ Should display: Anomaly list with 8 entries

### Database Check
```powershell
docker exec -it anomaly-postgres psql -U anomaly_user -d anomaly_detection -c "SELECT COUNT(*) FROM anomalies;"
```
✅ Should return: `count: 10`

---

## 🐛 Common Issues & Solutions

### Issue 1: "Network Error" in Dashboard

**Cause**: Frontend can't reach backend API

**Solutions**:
1. Verify backend is running on port 8001 (check terminal)
2. Check .env.local has correct URL: `http://localhost:8001`
3. Restart frontend with `npm start`
4. Hard refresh browser (Ctrl+Shift+R)

---

### Issue 2: Backend Won't Start (Port in Use)

**Error**: `ERROR: [Errno 10048] ... port 8001 is already in use`

**Solution**:
```powershell
# Find process using port 8001
Get-Process | Where-Object {$_.Name -eq "python"}

# Kill it
Stop-Process -Name python -Force

# Restart backend
cd dashboard
python -c "import uvicorn; uvicorn.run('api_local:app', host='0.0.0.0', port=8001, log_level='info')"
```

---

### Issue 3: Database Not Connected

**Error**: Backend shows "Database connection failed"

**Solutions**:
```powershell
# Check if container exists and is running
docker ps -a | Select-String "anomaly-postgres"

# If stopped, start it
docker start anomaly-postgres

# If doesn't exist, create it
docker run --name anomaly-postgres -e POSTGRES_PASSWORD=demo123 -e POSTGRES_USER=anomaly_user -e POSTGRES_DB=anomaly_detection -p 5432:5432 -d postgres:15

# Wait 10 seconds for PostgreSQL to start
Start-Sleep -Seconds 10

# Restart backend
```

---

### Issue 4: Empty Anomaly List

**Cause**: No data in database

**Solution**:
```powershell
# Re-run initialization script
cd "c:\Users\ask92\Anomaly Detection System\Endpoint-intelligence-agent"
python scripts/init_database.py
```

---

### Issue 5: CORS Error in Browser Console

**Error**: "Access to XMLHttpRequest... blocked by CORS policy"

**Cause**: Backend CORS not configured for localhost:3000

**Solution**: Already fixed in `api_local.py` - restart backend if needed

---

## 📝 Current Configuration

### Backend API
- **URL**: http://localhost:8001
- **File**: `dashboard/api_local.py`
- **Database**: PostgreSQL on localhost:5432
- **CORS**: Allows localhost:3000, 127.0.0.1:3000, 192.168.17.1:3000

### Frontend
- **URL**: http://localhost:3000
- **API URL**: http://localhost:8001 (from .env.local)
- **File**: `dashboard/frontend/src/services/api.ts`
- **Method**: POST /api/v1/anomalies

### Database
- **Host**: localhost:5432
- **Database**: anomaly_detection
- **User**: anomaly_user
- **Password**: demo123
- **Container**: anomaly-postgres (Docker)

---

## ✅ Success Indicators

When everything is working:

1. **Terminal 1** (Backend): Shows "Uvicorn running on http://0.0.0.0:8001"
2. **Terminal 2** (Frontend): Shows "webpack compiled successfully"
3. **Browser** (http://localhost:3000): Displays table with 8 anomalies
4. **Browser Console** (F12): No red errors
5. **Network Tab**: POST to /api/v1/anomalies returns 200 OK

---

## 🚀 Start All Services (Quick Commands)

```powershell
# Terminal 1: Start Backend
cd "c:\Users\ask92\Anomaly Detection System\Endpoint-intelligence-agent\dashboard"
python -c "import uvicorn; uvicorn.run('api_local:app', host='0.0.0.0', port=8001, log_level='info')"

# Terminal 2: Start Frontend
cd "c:\Users\ask92\Anomaly Detection System\Endpoint-intelligence-agent\dashboard\frontend"
npm start

# Browser: Open
http://localhost:3000
```

---

**💡 Tip**: If you still see "Network Error", open browser DevTools (F12) → Network tab and check what error the API request is returning. This will show the exact problem!
