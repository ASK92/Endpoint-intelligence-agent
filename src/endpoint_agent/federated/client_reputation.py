"""
Client Reputation System
Multi-round tracking of client behavior with decay and permanent bans.

Security: Identifies and penalizes malicious clients over time.
"""

import time
import sqlite3
import logging
from pathlib import Path
from typing import Dict, List, Optional
from dataclasses import dataclass
from threading import Lock


@dataclass
class ReputationRecord:
    """Client reputation record"""
    client_id: str
    reputation_score: float  # 0.0 (banned) to 1.0 (trusted)
    total_rounds: int
    selected_rounds: int  # Rounds where client was selected by Krum
    rejected_rounds: int  # Rounds where client was rejected
    last_updated: float
    is_banned: bool


class ClientReputationManager:
    """
    Manages client reputation with multi-round tracking.
    
    Reputation Rules:
    - Start at 1.0 (neutral)
    - +0.05 for being selected by Krum/TrimmedMean
    - -0.10 for being rejected by GAN validator
    - -0.20 for being filtered by Byzantine defense
    - Decay by 0.02 per round if not participating
    - Permanent ban if reputation < 0.1 for 3 consecutive rounds
    """
    
    def __init__(self, db_path: Path):
        """
        Initialize reputation manager.
        
        Args:
            db_path: SQLite database path
        """
        self.db_path = db_path
        self.lock = Lock()
        
        # Create database
        self._initialize_database()
        
        logging.info(f"Reputation Manager initialized: {db_path}")
    
    def _initialize_database(self):
        """Create reputation database"""
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS client_reputation (
                    client_id TEXT PRIMARY KEY,
                    reputation_score REAL NOT NULL,
                    total_rounds INTEGER DEFAULT 0,
                    selected_rounds INTEGER DEFAULT 0,
                    rejected_rounds INTEGER DEFAULT 0,
                    last_updated REAL NOT NULL,
                    is_banned BOOLEAN DEFAULT 0,
                    ban_reason TEXT
                )
            """)
            
            # Index for fast lookups
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_reputation_score
                ON client_reputation(reputation_score DESC)
            """)
            
            conn.commit()
    
    def register_client(self, client_id: str):
        """Register new client with default reputation"""
        with self.lock:
            with sqlite3.connect(str(self.db_path)) as conn:
                conn.execute("""
                    INSERT OR IGNORE INTO client_reputation
                    (client_id, reputation_score, last_updated)
                    VALUES (?, 1.0, ?)
                """, (client_id, time.time()))
                conn.commit()
        
        logging.info(f"Registered client {client_id} with reputation 1.0")
    
    def get_reputation(self, client_id: str) -> Optional[ReputationRecord]:
        """Get client reputation record"""
        with sqlite3.connect(str(self.db_path)) as conn:
            cursor = conn.execute("""
                SELECT client_id, reputation_score, total_rounds, selected_rounds,
                       rejected_rounds, last_updated, is_banned
                FROM client_reputation
                WHERE client_id = ?
            """, (client_id,))
            
            row = cursor.fetchone()
            
            if row:
                return ReputationRecord(
                    client_id=row[0],
                    reputation_score=row[1],
                    total_rounds=row[2],
                    selected_rounds=row[3],
                    rejected_rounds=row[4],
                    last_updated=row[5],
                    is_banned=bool(row[6])
                )
            
            return None
    
    def update_reputation(
        self,
        client_id: str,
        delta: float,
        reason: str
    ):
        """
        Update client reputation.
        
        Args:
            client_id: Client identifier
            delta: Change in reputation (+/-)
            reason: Reason for update
        """
        with self.lock:
            with sqlite3.connect(str(self.db_path)) as conn:
                # Get current reputation
                cursor = conn.execute("""
                    SELECT reputation_score, rejected_rounds
                    FROM client_reputation
                    WHERE client_id = ?
                """, (client_id,))
                
                row = cursor.fetchone()
                if not row:
                    self.register_client(client_id)
                    current_score = 1.0
                    rejected_rounds = 0
                else:
                    current_score = row[0]
                    rejected_rounds = row[1]
                
                # Update reputation (clamp to [0.0, 1.0])
                new_score = max(0.0, min(1.0, current_score + delta))
                
                # Track rejections
                if delta < 0:
                    rejected_rounds += 1
                else:
                    rejected_rounds = 0  # Reset on positive update
                
                # Check for permanent ban
                is_banned = False
                ban_reason = None
                
                if new_score < 0.1 and rejected_rounds >= 3:
                    is_banned = True
                    ban_reason = f"Low reputation ({new_score:.2f}) for 3+ rounds"
                    logging.warning(f"BANNED client {client_id}: {ban_reason}")
                
                # Update database
                conn.execute("""
                    UPDATE client_reputation
                    SET reputation_score = ?,
                        rejected_rounds = ?,
                        last_updated = ?,
                        is_banned = ?,
                        ban_reason = ?
                    WHERE client_id = ?
                """, (new_score, rejected_rounds, time.time(), is_banned, ban_reason, client_id))
                
                conn.commit()
        
        logging.info(f"Updated reputation for {client_id}: {delta:+.2f} ({reason}), new score: {new_score:.2f}")
    
    def record_round_participation(
        self,
        round_number: int,
        participating_clients: List[str],
        selected_clients: List[str],
        rejected_clients: List[str]
    ):
        """
        Record results of aggregation round.
        
        Args:
            round_number: Training round number
            participating_clients: All clients that submitted
            selected_clients: Clients selected by Byzantine defense
            rejected_clients: Clients rejected by Byzantine defense
        """
        # Reward selected clients
        for client_id in selected_clients:
            self.update_reputation(client_id, +0.05, f"selected_round_{round_number}")
            
            with self.lock:
                with sqlite3.connect(str(self.db_path)) as conn:
                    conn.execute("""
                        UPDATE client_reputation
                        SET total_rounds = total_rounds + 1,
                            selected_rounds = selected_rounds + 1
                        WHERE client_id = ?
                    """, (client_id,))
                    conn.commit()
        
        # Penalize rejected clients
        for client_id in rejected_clients:
            self.update_reputation(client_id, -0.20, f"rejected_round_{round_number}")
            
            with self.lock:
                with sqlite3.connect(str(self.db_path)) as conn:
                    conn.execute("""
                        UPDATE client_reputation
                        SET total_rounds = total_rounds + 1
                        WHERE client_id = ?
                    """, (client_id,))
                    conn.commit()
        
        # Apply decay to non-participating clients
        all_clients = self.get_all_clients()
        non_participating = set(all_clients) - set(participating_clients)
        
        for client_id in non_participating:
            self.update_reputation(client_id, -0.02, f"absent_round_{round_number}")
    
    def get_all_clients(self) -> List[str]:
        """Get all registered client IDs"""
        with sqlite3.connect(str(self.db_path)) as conn:
            cursor = conn.execute("SELECT client_id FROM client_reputation")
            return [row[0] for row in cursor.fetchall()]
    
    def get_top_clients(self, n: int = 10) -> List[ReputationRecord]:
        """Get top n clients by reputation"""
        with sqlite3.connect(str(self.db_path)) as conn:
            cursor = conn.execute("""
                SELECT client_id, reputation_score, total_rounds, selected_rounds,
                       rejected_rounds, last_updated, is_banned
                FROM client_reputation
                WHERE is_banned = 0
                ORDER BY reputation_score DESC
                LIMIT ?
            """, (n,))
            
            return [
                ReputationRecord(
                    client_id=row[0],
                    reputation_score=row[1],
                    total_rounds=row[2],
                    selected_rounds=row[3],
                    rejected_rounds=row[4],
                    last_updated=row[5],
                    is_banned=bool(row[6])
                )
                for row in cursor.fetchall()
            ]
    
    def is_client_banned(self, client_id: str) -> bool:
        """Check if client is permanently banned"""
        record = self.get_reputation(client_id)
        return record.is_banned if record else False
