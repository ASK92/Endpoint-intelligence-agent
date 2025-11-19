#!/usr/bin/env python3
"""
Create Initial Admin User for Dashboard
Generates admin credentials with proper role assignments
"""

import asyncio
import argparse
import secrets
import sys
import os
from pathlib import Path
from datetime import datetime, timedelta
import asyncpg
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
import bcrypt

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))
sys.path.insert(0, str(Path(__file__).parent.parent))

from dashboard.encrypted_storage import EncryptedStorage
from dashboard.access_control import ZeroTrustAccessController, Role, Permission


async def create_admin_user(
    analyst_id: str,
    email: str,
    role: str,
    database_url: str,
    master_key: bytes
):
    """
    Create admin user with full permissions
    
    Args:
        analyst_id: Unique analyst identifier
        email: Admin email address
        role: Role name (admin, analyst, viewer)
        database_url: PostgreSQL connection string
        master_key: Master encryption key
    """
    print(f"\n{'='*70}")
    print("🔐 CREATING ADMIN USER")
    print(f"{'='*70}\n")
    
    # Connect to database
    print(f"📡 Connecting to database...")
    try:
        pool = await asyncpg.create_pool(database_url, min_size=1, max_size=2)
        print(f"✅ Database connection established")
    except Exception as e:
        print(f"❌ Database connection failed: {e}")
        sys.exit(1)
    
    try:
        # Initialize storage
        print(f"\n📦 Initializing encrypted storage...")
        storage = EncryptedStorage(pool, master_key)
        await storage.initialize()
        print(f"✅ Storage initialized")
        
        # Generate password
        password = secrets.token_urlsafe(32)
        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
        
        # Create user
        print(f"\n👤 Creating user '{analyst_id}'...")
        async with pool.acquire() as conn:
            # Check if user exists
            existing = await conn.fetchval(
                "SELECT id FROM analysts WHERE id = $1",
                analyst_id
            )
            
            if existing:
                print(f"⚠️  User '{analyst_id}' already exists")
                response = input("Overwrite? (yes/no): ")
                if response.lower() != 'yes':
                    print("❌ Aborted")
                    return
                
                await conn.execute(
                    "DELETE FROM analysts WHERE id = $1",
                    analyst_id
                )
            
            # Insert user
            await conn.execute("""
                INSERT INTO analysts (
                    id,
                    email,
                    password_hash,
                    role,
                    tenant_id,
                    created_at,
                    last_login,
                    active
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            """,
                analyst_id,
                email,
                password_hash.decode(),
                role,
                'default',  # Default tenant
                datetime.utcnow(),
                None,
                True
            )
            
            print(f"✅ User created successfully")
        
        # Display credentials
        print(f"\n{'='*70}")
        print("✅ ADMIN USER CREATED SUCCESSFULLY")
        print(f"{'='*70}\n")
        print(f"Analyst ID:  {analyst_id}")
        print(f"Email:       {email}")
        print(f"Role:        {role}")
        print(f"Password:    {password}")
        print(f"\n⚠️  IMPORTANT: Save this password securely!")
        print(f"⚠️  It will not be displayed again.\n")
        print(f"{'='*70}\n")
        
        # Save to secure file
        credentials_file = Path.home() / f'.admin_credentials_{analyst_id}.txt'
        with open(credentials_file, 'w') as f:
            f.write(f"Analyst ID: {analyst_id}\n")
            f.write(f"Email: {email}\n")
            f.write(f"Password: {password}\n")
            f.write(f"Created: {datetime.utcnow().isoformat()}\n")
        
        # Secure file permissions (Unix only)
        if os.name != 'nt':
            os.chmod(credentials_file, 0o600)
        
        print(f"📄 Credentials saved to: {credentials_file}")
        print(f"🔒 File permissions: 600 (owner read/write only)\n")
        
    finally:
        await pool.close()
        print(f"✅ Database connection closed")


async def initialize_database_schema(database_url: str):
    """Initialize complete database schema"""
    print(f"\n{'='*70}")
    print("📊 INITIALIZING DATABASE SCHEMA")
    print(f"{'='*70}\n")
    
    pool = await asyncpg.create_pool(database_url, min_size=1, max_size=2)
    
    try:
        async with pool.acquire() as conn:
            # Enable extensions
            print("🔧 Enabling PostgreSQL extensions...")
            await conn.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm;")
            await conn.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto;")
            print("✅ Extensions enabled")
            
            # Create analysts table
            print("\n👥 Creating analysts table...")
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS analysts (
                    id VARCHAR(100) PRIMARY KEY,
                    email VARCHAR(255) UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role VARCHAR(50) NOT NULL,
                    tenant_id VARCHAR(100) NOT NULL,
                    permissions JSONB DEFAULT '[]',
                    created_at TIMESTAMPTZ DEFAULT NOW(),
                    last_login TIMESTAMPTZ,
                    active BOOLEAN DEFAULT TRUE,
                    mfa_enabled BOOLEAN DEFAULT FALSE,
                    mfa_secret TEXT
                );
                
                CREATE INDEX IF NOT EXISTS idx_analysts_email ON analysts(email);
                CREATE INDEX IF NOT EXISTS idx_analysts_tenant ON analysts(tenant_id);
            """)
            print("✅ Analysts table created")
            
            # Create endpoints table
            print("\n💻 Creating endpoints table...")
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS endpoints (
                    id VARCHAR(100) PRIMARY KEY,
                    device_name VARCHAR(255) NOT NULL,
                    tenant_id VARCHAR(100) NOT NULL,
                    status VARCHAR(50) DEFAULT 'active',
                    last_seen TIMESTAMPTZ,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                );
                
                CREATE INDEX IF NOT EXISTS idx_endpoints_tenant ON endpoints(tenant_id);
            """)
            print("✅ Endpoints table created")
            
            # Create audit log table
            print("\n📋 Creating audit_log table...")
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    id SERIAL PRIMARY KEY,
                    sequence_number BIGINT UNIQUE NOT NULL,
                    timestamp TIMESTAMPTZ NOT NULL,
                    action VARCHAR(100) NOT NULL,
                    analyst_id VARCHAR(100),
                    endpoint_id VARCHAR(100),
                    anomaly_id VARCHAR(100),
                    severity VARCHAR(20),
                    metadata JSONB DEFAULT '{}',
                    previous_hash TEXT NOT NULL,
                    current_hash TEXT NOT NULL,
                    signature BYTEA NOT NULL,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                );
                
                CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
                CREATE INDEX IF NOT EXISTS idx_audit_analyst ON audit_log(analyst_id);
                CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);
            """)
            print("✅ Audit log table created")
            
            print(f"\n{'='*70}")
            print("✅ DATABASE SCHEMA INITIALIZED")
            print(f"{'='*70}\n")
            
    finally:
        await pool.close()


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="Create admin user for Anomaly Detection Dashboard"
    )
    parser.add_argument(
        '--analyst-id',
        required=True,
        help='Unique analyst identifier'
    )
    parser.add_argument(
        '--email',
        required=True,
        help='Admin email address'
    )
    parser.add_argument(
        '--role',
        default='admin',
        choices=['admin', 'analyst', 'viewer'],
        help='User role (default: admin)'
    )
    parser.add_argument(
        '--database-url',
        default=os.getenv('DATABASE_URL'),
        help='PostgreSQL connection URL (default: $DATABASE_URL)'
    )
    parser.add_argument(
        '--master-key',
        default=os.getenv('MASTER_KEY'),
        help='Master encryption key (hex, default: $MASTER_KEY)'
    )
    parser.add_argument(
        '--init-schema',
        action='store_true',
        help='Initialize database schema before creating user'
    )
    
    args = parser.parse_args()
    
    # Validate inputs
    if not args.database_url:
        print("❌ Error: DATABASE_URL not provided")
        print("   Set via --database-url or $DATABASE_URL environment variable")
        sys.exit(1)
    
    if not args.master_key:
        print("❌ Error: MASTER_KEY not provided")
        print("   Set via --master-key or $MASTER_KEY environment variable")
        sys.exit(1)
    
    try:
        master_key = bytes.fromhex(args.master_key)
        if len(master_key) != 32:
            print("❌ Error: MASTER_KEY must be 32 bytes (64 hex characters)")
            sys.exit(1)
    except ValueError:
        print("❌ Error: MASTER_KEY must be valid hex string")
        sys.exit(1)
    
    # Run async operations
    async def run():
        if args.init_schema:
            await initialize_database_schema(args.database_url)
        
        await create_admin_user(
            args.analyst_id,
            args.email,
            args.role,
            args.database_url,
            master_key
        )
    
    asyncio.run(run())


if __name__ == '__main__':
    main()
