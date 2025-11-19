"""Pytest configuration and fixtures"""

import pytest
import tempfile
from pathlib import Path
from crypto.attestor import CryptographicEventAttestor
from audit.tamper_proof_logger import TamperProofLogger  # UPDATED
from storage.secure_model_storage import SecureModelStorage


@pytest.fixture
def temp_dir():
    """Create temporary directory for tests"""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def attestor():
    """Create CryptographicEventAttestor instance"""
    return CryptographicEventAttestor()


@pytest.fixture
def logger(temp_dir, attestor):
    """Create TamperProofLogger instance"""
    log_path = temp_dir / "test_audit.db"
    return TamperProofLogger(log_path, attestor)


@pytest.fixture
def model_storage(temp_dir, logger):
    """Create SecureModelStorage instance"""
    storage_path = temp_dir / "models"
    return SecureModelStorage(storage_path, "test-device", logger)
