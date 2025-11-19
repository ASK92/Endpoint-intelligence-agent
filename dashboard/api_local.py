"""
Local Development Server for Anomaly Detection Dashboard API
Simplified CORS and configuration for local testing
"""

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional
from datetime import datetime
import asyncpg
import os

# Initialize FastAPI
app = FastAPI(
    title="Anomaly Dashboard API",
    version="1.0.0",
    description="Local development API for anomaly detection dashboard"
)

# CORS for local development
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://192.168.17.1:3000"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Database connection pool
db_pool = None

# Database configuration
DB_CONFIG = {
    'host': 'localhost',
    'port': 5432,
    'database': 'anomaly_detection',
    'user': 'anomaly_user',
    'password': 'demo123'
}

# Pydantic models
class Anomaly(BaseModel):
    id: int
    endpoint_id: str
    timestamp: int
    anomaly_type: str
    severity: str
    confidence: float
    metadata: dict

class AnomalyQuery(BaseModel):
    limit: Optional[int] = 100
    severity: Optional[List[str]] = None
    start_time: Optional[int] = None
    end_time: Optional[int] = None

class FeedbackSubmission(BaseModel):
    anomaly_id: int
    feedback_type: str  # "true_positive" or "false_positive"
    comment: Optional[str] = None

@app.on_event("startup")
async def startup():
    """Initialize database pool on startup"""
    global db_pool
    print("🚀 Starting API server...")
    print(f"📡 Connecting to database at {DB_CONFIG['host']}:{DB_CONFIG['port']}...")
    try:
        db_pool = await asyncpg.create_pool(**DB_CONFIG, min_size=2, max_size=10)
        print("✅ Database pool created")
        
        # Test query
        async with db_pool.acquire() as conn:
            count = await conn.fetchval('SELECT COUNT(*) FROM anomalies')
            print(f"✅ Database connected - {count} anomalies in database")
    except Exception as e:
        print(f"❌ Database connection failed: {e}")
        raise

@app.on_event("shutdown")
async def shutdown():
    """Close database pool on shutdown"""
    global db_pool
    if db_pool:
        await db_pool.close()
        print("✅ Database pool closed")

@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "service": "Anomaly Detection Dashboard API",
        "version": "1.0.0",
        "status": "running"
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    global db_pool
    
    if not db_pool:
        raise HTTPException(status_code=503, detail="Database not connected")
    
    try:
        async with db_pool.acquire() as conn:
            await conn.fetchval('SELECT 1')
        
        return {
            "status": "healthy",
            "database": "connected",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Database error: {str(e)}")

@app.post("/api/v1/anomalies")
async def query_anomalies(query: AnomalyQuery):
    """Query anomalies with filters"""
    global db_pool
    
    if not db_pool:
        raise HTTPException(status_code=503, detail="Database not connected")
    
    try:
        async with db_pool.acquire() as conn:
            # Build query
            sql = "SELECT * FROM anomalies WHERE 1=1"
            params = []
            param_count = 0
            
            # Filter by severity
            if query.severity:
                param_count += 1
                sql += f" AND severity = ANY(${param_count})"
                params.append(query.severity)
            
            # Filter by time range
            if query.start_time:
                param_count += 1
                sql += f" AND timestamp >= ${param_count}"
                params.append(query.start_time)
            
            if query.end_time:
                param_count += 1
                sql += f" AND timestamp <= ${param_count}"
                params.append(query.end_time)
            
            # Order and limit
            sql += " ORDER BY timestamp DESC"
            
            if query.limit:
                param_count += 1
                sql += f" LIMIT ${param_count}"
                params.append(query.limit)
            
            # Execute query
            rows = await conn.fetch(sql, *params)
            
            # Convert to dict
            anomalies = []
            for row in rows:
                anomalies.append({
                    "id": row['id'],
                    "endpoint_id": row['endpoint_id'],
                    "timestamp": row['timestamp'],
                    "anomaly_type": row['anomaly_type'],
                    "severity": row['severity'],
                    "confidence": row['confidence'],
                    "metadata": row['metadata']
                })
            
            return {
                "anomalies": anomalies,
                "count": len(anomalies),
                "query": query.dict()
            }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Query failed: {str(e)}")

@app.post("/api/v1/feedback")
async def submit_feedback(feedback: FeedbackSubmission):
    """Submit feedback on an anomaly"""
    global db_pool
    
    if not db_pool:
        raise HTTPException(status_code=503, detail="Database not connected")
    
    try:
        async with db_pool.acquire() as conn:
            # Verify anomaly exists
            anomaly = await conn.fetchrow(
                'SELECT id FROM anomalies WHERE id = $1',
                feedback.anomaly_id
            )
            
            if not anomaly:
                raise HTTPException(status_code=404, detail="Anomaly not found")
            
            # Insert feedback (using user_id = 1 for admin)
            feedback_id = await conn.fetchval('''
                INSERT INTO feedback (anomaly_id, user_id, feedback_type, comment)
                VALUES ($1, $2, $3, $4)
                RETURNING id
            ''', feedback.anomaly_id, 1, feedback.feedback_type, feedback.comment)
            
            return {
                "feedback_id": feedback_id,
                "anomaly_id": feedback.anomaly_id,
                "feedback_type": feedback.feedback_type,
                "status": "submitted",
                "message": "Feedback recorded successfully"
            }
    
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Feedback submission failed: {str(e)}")

@app.get("/api/v1/stats")
async def get_stats():
    """Get dashboard statistics"""
    global db_pool
    
    if not db_pool:
        raise HTTPException(status_code=503, detail="Database not connected")
    
    try:
        async with db_pool.acquire() as conn:
            total = await conn.fetchval('SELECT COUNT(*) FROM anomalies')
            critical = await conn.fetchval('SELECT COUNT(*) FROM anomalies WHERE severity = $1', 'critical')
            high = await conn.fetchval('SELECT COUNT(*) FROM anomalies WHERE severity = $1', 'high')
            medium = await conn.fetchval('SELECT COUNT(*) FROM anomalies WHERE severity = $1', 'medium')
            
            return {
                "total_anomalies": total,
                "by_severity": {
                    "critical": critical,
                    "high": high,
                    "medium": medium,
                    "low": total - critical - high - medium
                }
            }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Stats query failed: {str(e)}")

if __name__ == "__main__":
    import uvicorn
    print("\n" + "="*60)
    print("🚀 Starting Anomaly Detection Dashboard API")
    print("="*60)
    print(f"\n📍 API: http://localhost:8000")
    print(f"📍 Docs: http://localhost:8000/docs")
    print(f"📍 Health: http://localhost:8000/health")
    print(f"\n🔗 Frontend should be at: http://localhost:3000")
    print("="*60 + "\n")
    
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")
