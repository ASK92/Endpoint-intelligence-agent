"""Pytest configuration for coordinator tests"""

import pytest
import tempfile
from pathlib import Path
from crypto.attestor import CryptographicEventAttestor
from logging.tamper_proof_logger import TamperProofLogger
from endpoint_agent.coordinator.event_validator import EventValidator
from endpoint_agent.coordinator.rbac_controller import RBACController, Role
from endpoint_agent.coordinator.correlation_engine import CorrelationEngine


@pytest.fixture
def temp_dir():
    """Create temporary directory"""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def attestor():
    """Create attestor"""
    return CryptographicEventAttestor()


@pytest.fixture
def logger(temp_dir, attestor):
    """Create logger"""
    return TamperProofLogger(temp_dir / "audit.db", attestor)


@pytest.fixture
def validator(logger):
    """Create event validator"""
    return EventValidator(logger)


@pytest.fixture
def rbac(logger):
    """Create RBAC controller"""
    return RBACController(logger)


@pytest.fixture
def correlation_engine(logger, validator):
    """Create correlation engine"""
    return CorrelationEngine(logger, validator)
