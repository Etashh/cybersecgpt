"""
CyberSecGPT - A specialized AI model for cybersecurity analysis.

This package provides tools for threat detection, vulnerability assessment,
and security best practices using advanced language models.
"""

__version__ = "0.1.0"
__author__ = "CyberSecGPT Team"
__license__ = "MIT"

from .models import CyberSecGPTModel
from .inference import SecurityAnalyzer
from .utils import SecurityUtils

__all__ = [
    "CyberSecGPTModel",
    "SecurityAnalyzer", 
    "SecurityUtils",
]
