#!/usr/bin/env python3
"""
Create admin user for the Anomaly Detection Dashboard
Simple script to create an admin user with proper credentials
"""

import asyncio
import asyncpg
import bcrypt
import sys

# Database configuration
DB_CONFIG = {
    'host': 'localhost',
    'port': 5432,
    'database': 'anomaly_detection',
    'user': 'anomaly_user',
    'password': 'demo123'
}

async def create_admin():
    """Create admin user"""
    
    print("=" * 60)
    print("Create Admin User for Anomaly Detection Dashboard")
    print("=" * 60)
    
    try:
        # Connect to database
        print(f"\nConnecting to database...")
        conn = await asyncpg.connect(**DB_CONFIG)
        print("✓ Connected")
        
        # Admin credentials
        username = "admin"
        password = "Admin@123"  # Change this after first login!
        role = "admin"
        
        # Hash password with bcrypt
        print(f"\nHashing password...")
        password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        print("✓ Password hashed")
        
        # Check if admin already exists
        existing = await conn.fetchval(
            'SELECT id FROM users WHERE username = $1',
            username
        )
        
        if existing:
            print(f"\n⚠️  User '{username}' already exists (ID: {existing})")
            response = input("Delete and recreate? (yes/no): ")
            if response.lower() == 'yes':
                await conn.execute('DELETE FROM users WHERE username = $1', username)
                print(f"✓ Deleted existing user")
            else:
                print("❌ Aborted")
                await conn.close()
                return 1
        
        # Create admin user
        print(f"\nCreating admin user...")
        user_id = await conn.fetchval('''
            INSERT INTO users (username, password_hash, role)
            VALUES ($1, $2, $3)
            RETURNING id
        ''', username, password_hash, role)
        
        print(f"✓ Admin user created with ID: {user_id}")
        
        # Verify user was created
        user = await conn.fetchrow('SELECT * FROM users WHERE id = $1', user_id)
        
        print("\n" + "=" * 60)
        print("✅ Admin User Created Successfully!")
        print("=" * 60)
        print(f"\nCredentials:")
        print(f"  Username: {username}")
        print(f"  Password: {password}")
        print(f"  Role:     {role}")
        print(f"\n⚠️  IMPORTANT: Change the password after first login!")
        print("\nYou can now start the backend server:")
        print("  cd dashboard")
        print("  uvicorn api:app --reload --host 0.0.0.0 --port 8000")
        print("=" * 60)
        
        await conn.close()
        return 0
        
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return 1

if __name__ == "__main__":
    exit_code = asyncio.run(create_admin())
    sys.exit(exit_code)
