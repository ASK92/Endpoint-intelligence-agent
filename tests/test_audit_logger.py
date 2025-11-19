"""
Unit Tests for Tamper-Proof Audit Logger
Tests hash chaining, signatures, and integrity verification
"""

import unittest
import tempfile
import sqlite3
from pathlib import Path
from crypto.attestor import CryptographicEventAttestor
from audit.tamper_proof_logger import TamperProofLogger  # UPDATED


class TestTamperProofLogger(unittest.TestCase):
    """Test tamper-proof logging functionality"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.temp_dir = tempfile.mkdtemp()
        self.log_path = Path(self.temp_dir) / "test_audit.db"
        self.attestor = CryptographicEventAttestor()
        self.logger = TamperProofLogger(self.log_path, self.attestor)
    
    def test_log_creation(self):
        """Test log entry creation"""
        self.logger.log("INFO", "TestComponent", "Test message", {"key": "value"})
        
        logs = self.logger.get_logs(limit=1)
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]['message'], "Test message")
        self.assertEqual(logs[0]['log_level'], "INFO")
        self.assertEqual(logs[0]['component'], "TestComponent")
    
    def test_multiple_log_entries(self):
        """Test multiple log entries with sequential numbering"""
        for i in range(5):
            self.logger.log("INFO", "Test", f"Message {i}")
        
        logs = self.logger.get_logs(limit=10)
        self.assertEqual(len(logs), 5)
        
        # Verify messages (reversed order due to DESC sorting)
        for i, log in enumerate(reversed(logs)):
            self.assertEqual(log['message'], f"Message {i}")
            self.assertEqual(log['sequence_number'], i)
    
    def test_log_integrity_verification(self):
        """Test log integrity checking"""
        # Write multiple log entries
        for i in range(10):
            self.logger.log("INFO", "Test", f"Message {i}")
        
        # Verify integrity
        self.assertTrue(self.logger.verify_log_integrity())
    
    def test_tampering_detection(self):
        """Test detection of log tampering"""
        # Write logs
        for i in range(5):
            self.logger.log("INFO", "Test", f"Message {i}")
        
        # Verify integrity before tampering
        self.assertTrue(self.logger.verify_log_integrity())
        
        # Tamper with database directly
        conn = sqlite3.connect(str(self.log_path))
        conn.execute("UPDATE audit_log SET message = 'tampered' WHERE id = 3")
        conn.commit()
        conn.close()
        
        # Integrity check should fail
        self.assertFalse(self.logger.verify_log_integrity())
    
    def test_hash_chain_continuity(self):
        """Test that hash chain is continuous"""
        for i in range(5):
            self.logger.log("INFO", "Test", f"Message {i}")
        
        # Query all logs
        conn = sqlite3.connect(str(self.log_path))
        cursor = conn.execute("""
            SELECT previous_hash, current_hash, sequence_number
            FROM audit_log
            ORDER BY id ASC
        """)
        
        rows = cursor.fetchall()
        conn.close()
        
        # Verify chain
        for i in range(len(rows)):
            if i == 0:
                # First entry has empty previous hash
                self.assertEqual(rows[i][0], "")
            else:
                # Each entry's previous_hash should match previous entry's current_hash
                self.assertEqual(rows[i][0], rows[i-1][1])


if __name__ == '__main__':
    unittest.main()
