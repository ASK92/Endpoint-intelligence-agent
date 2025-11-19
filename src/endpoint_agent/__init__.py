"""Endpoint Intelligence Agent - Production-grade security monitoring"""

__version__ = "1.0.0"

from .agent import EndpointAgent
from .config.security_config import SecurityConfig

__all__ = ["EndpointAgent", "SecurityConfig"]
