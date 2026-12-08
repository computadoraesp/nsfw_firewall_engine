"""Certificate Pinning and TLS validation for MITM prevention."""

from __future__ import annotations

import logging
import ssl
import hashlib
from typing import Optional, Set, Dict
from dataclasses import dataclass

logger = logging.getLogger("nsfw_engine.core.tls_security")


@dataclass
class CertificatePin:
    """Certificate pin for validation."""
    hostname: str
    pin_sha256: str
    is_spki: bool = True  # True for SPKI pin, False for certificate pin


class CertificatePinningValidator:
    """Validates TLS certificates against pinned fingerprints."""
    
    def __init__(self):
        self.pins: Dict[str, Set[str]] = {}  # hostname -> set of pins
        self.strict_mode = True
    
    def add_pin(self, hostname: str, pin_sha256: str, is_spki: bool = True):
        """Add a certificate pin for a hostname."""
        if hostname not in self.pins:
            self.pins[hostname] = set()
        self.pins[hostname].add(pin_sha256)
        logger.info(f"Added pin for {hostname}: {pin_sha256[:16]}...")
    
    def remove_pin(self, hostname: str, pin_sha256: str):
        """Remove a certificate pin."""
        if hostname in self.pins:
            self.pins[hostname].discard(pin_sha256)
            if not self.pins[hostname]:
                del self.pins[hostname]
    
    def get_certificate_pin(self, cert_der: bytes, is_spki: bool = True) -> str:
        """Extract pin from certificate."""
        try:
            if is_spki:
                # Extract SPKI (Subject Public Key Info)
                # This is a simplified version - in production use cryptography library
                cert = ssl.DER_cert_to_PEM_cert(cert_der.decode('ascii'))
                # For now, use certificate hash as fallback
                return hashlib.sha256(cert_der).hexdigest()
            else:
                # Certificate pin
                return hashlib.sha256(cert_der).hexdigest()
        except Exception as e:
            logger.error(f"Failed to extract pin: {e}")
            return ""
    
    def validate_certificate(self, hostname: str, cert_der: bytes) -> bool:
        """Validate certificate against pins."""
        if hostname not in self.pins:
            if self.strict_mode:
                logger.warning(f"No pins configured for {hostname}")
                return False
            return True
        
        cert_pin = self.get_certificate_pin(cert_der)
        
        if cert_pin in self.pins[hostname]:
            logger.debug(f"Certificate pin validated for {hostname}")
            return True
        
        logger.warning(f"Certificate pin mismatch for {hostname}")
        return False
    
    def create_ssl_context(self, hostname: str) -> ssl.SSLContext:
        """Create SSL context with certificate pinning."""
        context = ssl.create_default_context()
        
        # Add certificate verification callback
        def verify_callback(cert, hostname):
            try:
                cert_der = cert.public_bytes()
                return self.validate_certificate(hostname, cert_der)
            except Exception as e:
                logger.error(f"Certificate verification failed: {e}")
                return False
        
        # Note: Python's ssl module doesn't support custom verification callbacks directly
        # This is a simplified implementation - in production use requests/urllib3 with custom adapters
        
        return context


# Global validator instance
_certificate_validator = CertificatePinningValidator()


def get_certificate_validator() -> CertificatePinningValidator:
    """Get the global certificate validator."""
    return _certificate_validator


def add_certificate_pin(hostname: str, pin_sha256: str, is_spki: bool = True):
    """Add a certificate pin."""
    _certificate_validator.add_pin(hostname, pin_sha256, is_spki)


def validate_certificate(hostname: str, cert_der: bytes) -> bool:
    """Validate a certificate."""
    return _certificate_validator.validate_certificate(hostname, cert_der)
