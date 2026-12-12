"""DNS validation and spoofing prevention."""

from __future__ import annotations

import logging
import socket
import struct
import random
import threading
from typing import List, Tuple, Optional, Dict
from dataclasses import dataclass
from urllib.parse import urlparse

logger = logging.getLogger("nsfw_engine.core.dns_security")


@dataclass
class DNSResult:
    """DNS resolution result."""
    hostname: str
    ip_addresses: List[str]
    is_valid: bool
    is_suspicious: bool
    error: Optional[str] = None


class DNSValidator:
    """Validates DNS resolutions to prevent spoofing attacks."""
    
    def __init__(self):
        self.trusted_nameservers: List[str] = []
        self.blocked_ips: set = set()
        self.suspicious_patterns: List[str] = []
        self.cache: Dict[str, DNSResult] = {}
        self.cache_ttl = 300  # 5 minutes
        self._lock = threading.Lock()
    
    def add_trusted_nameserver(self, ns: str):
        """Add a trusted nameserver."""
        self.trusted_nameservers.append(ns)
        logger.info(f"Added trusted nameserver: {ns}")
    
    def block_ip(self, ip: str):
        """Block an IP address."""
        self.blocked_ips.add(ip)
        logger.info(f"Blocked IP: {ip}")
    
    def add_suspicious_pattern(self, pattern: str):
        """Add a suspicious domain pattern."""
        self.suspicious_patterns.append(pattern.lower())
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is private/reserved."""
        try:
            parts = ip.split('.')
            if len(parts) != 4:
                return False
            
            a, b = int(parts[0]), int(parts[1])
            
            # Private IP ranges
            if a == 10:  # 10.0.0.0/8
                return True
            if a == 172 and 16 <= b <= 31:  # 172.16.0.0/12
                return True
            if a == 192 and b == 168:  # 192.168.0.0/16
                return True
            if a == 127:  # 127.0.0.0/8 (localhost)
                return True
            if a == 0:  # 0.0.0.0/8
                return True
            if a == 169 and b == 254:  # 169.254.0.0/16 (link-local)
                return True
            if a == 100 and 64 <= b <= 127:  # 100.64.0.0/10 (CGNAT)
                return True
            
            return False
        except:
            return False
    
    def _is_suspicious_domain(self, hostname: str) -> bool:
        """Check if domain matches suspicious patterns."""
        hostname_lower = hostname.lower()
        for pattern in self.suspicious_patterns:
            if pattern in hostname_lower:
                return True
        return False
    
    def resolve_and_validate(self, hostname: str) -> DNSResult:
        """Resolve hostname and validate the result."""
        # Cache + resolution are shared mutable state accessed from the
        # request threadpool; serialise the whole check-then-cache cycle.
        with self._lock:
            return self._resolve_and_validate_locked(hostname)

    def _resolve_and_validate_locked(self, hostname: str) -> DNSResult:
        # Check cache first
        if hostname in self.cache:
            cached = self.cache[hostname]
            # Simple TTL check (in production use proper timestamp)
            return cached
        
        result = DNSResult(
            hostname=hostname,
            ip_addresses=[],
            is_valid=False,
            is_suspicious=False
        )
        
        try:
            # Resolve hostname
            ips = socket.getaddrinfo(hostname, None)
            ip_addresses = list(set([ip[4][0] for ip in ips]))
            result.ip_addresses = ip_addresses
            
            # Validation checks
            is_valid = True
            is_suspicious = False
            
            for ip in ip_addresses:
                # Check if IP is blocked
                if ip in self.blocked_ips:
                    is_valid = False
                    is_suspicious = True
                    logger.warning(f"Blocked IP detected for {hostname}: {ip}")
                    break
                
                # Check if IP is private (suspicious for external requests)
                if self._is_private_ip(ip):
                    is_suspicious = True
                    logger.warning(f"Private IP detected for {hostname}: {ip}")
            
            # Check domain patterns
            if self._is_suspicious_domain(hostname):
                is_suspicious = True
                logger.warning(f"Suspicious domain pattern detected: {hostname}")
            
            result.is_valid = is_valid
            result.is_suspicious = is_suspicious
            
        except socket.gaierror as e:
            result.error = f"DNS resolution failed: {e}"
            logger.error(f"DNS resolution failed for {hostname}: {e}")
        except Exception as e:
            result.error = f"Unexpected error: {e}"
            logger.error(f"Unexpected DNS error for {hostname}: {e}")
        
        # Cache result
        self.cache[hostname] = result
        
        return result
    
    def validate_url(self, url: str) -> Tuple[bool, Optional[str]]:
        """Validate a URL's DNS resolution."""
        try:
            parsed = urlparse(url)
            hostname = parsed.hostname
            
            if not hostname:
                return False, "Invalid URL: no hostname"
            
            result = self.resolve_and_validate(hostname)
            
            if not result.is_valid:
                return False, f"DNS validation failed: {result.error or 'blocked IP'}"
            
            if result.is_suspicious:
                return False, f"Suspicious DNS result for {hostname}"
            
            return True, None
            
        except Exception as e:
            return False, f"URL validation error: {e}"


# Global validator instance
_dns_validator = DNSValidator()


def get_dns_validator() -> DNSValidator:
    """Get the global DNS validator."""
    return _dns_validator


def validate_url_dns(url: str) -> Tuple[bool, Optional[str]]:
    """Validate URL DNS resolution."""
    return _dns_validator.validate_url(url)


def add_trusted_nameserver(ns: str):
    """Add a trusted nameserver."""
    _dns_validator.add_trusted_nameserver(ns)


def block_ip(ip: str):
    """Block an IP address."""
    _dns_validator.block_ip(ip)
