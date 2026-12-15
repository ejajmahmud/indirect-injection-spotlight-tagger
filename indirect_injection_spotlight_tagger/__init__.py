"""Indirect Injection Spotlight Tagger: cryptographic delimiter tagging & smuggling detector."""
from .core import (
    DetectionFinding,
    SpotlightError,
    SpotlightResult,
    VerificationResult,
    apply_datamarking,
    detect_injection_attempts,
    normalize_untrusted_text,
    spotlight_tool_output,
    verify_spotlight_envelope,
)

__version__ = "0.1.0"
__all__ = [
    "DetectionFinding",
    "SpotlightError",
    "SpotlightResult",
    "VerificationResult",
    "apply_datamarking",
    "detect_injection_attempts",
    "normalize_untrusted_text",
    "spotlight_tool_output",
    "verify_spotlight_envelope",
]
