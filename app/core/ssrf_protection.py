"""SSRF (Server-Side Request Forgery) protection for URL validation."""

from __future__ import annotations

import logging
import socket
import ipaddress
from typing import Optional, List, Tuple
from urllib.parse import urlparse
from dataclasses import dataclass

logger = logging.getLogger("nsfw_engine.core.ssrf_protection")


@dataclass
class SSRFResult:
    """Result of SSRF validation."""
    is_safe: bool
    reason: str
    resolved_ips: List[str]
    blocked_ip: Optional[str] = None


class SSRFProtector:
    """Protects against SSRF attacks by validating URLs and blocking internal resources."""
    
    def __init__(self):
        # Private IP ranges to block
        self.blocked_networks = [
            ipaddress.ip_network('10.0.0.0/8'),      # Private
            ipaddress.ip_network('172.16.0.0/12'),   # Private
            ipaddress.ip_network('192.168.0.0/16'),  # Private
            ipaddress.ip_network('127.0.0.0/8'),     # Loopback
            ipaddress.ip_network('169.254.0.0/16'),  # Link-local
            ipaddress.ip_network('0.0.0.0/8'),       # Current network
            ipaddress.ip_network('100.64.0.0/10'),   # CGNAT
            ipaddress.ip_network('192.0.0.0/24'),    # IETF Protocol Assignments
            ipaddress.ip_network('192.0.2.0/24'),    # TEST-NET-1
            ipaddress.ip_network('198.18.0.0/15'),   # Benchmarking
            ipaddress.ip_network('198.51.100.0/24'), # TEST-NET-2
            ipaddress.ip_network('203.0.113.0/24'),  # TEST-NET-3
            ipaddress.ip_network('224.0.0.0/4'),     # Multicast
            ipaddress.ip_network('240.0.0.0/4'),     # Reserved
        ]
        
        # Cloud metadata endpoints to block
        self.blocked_metadata_ips = [
            '169.254.169.254',  # AWS, GCP, Azure
            'fd00:ec2::254',    # AWS IPv6
        ]
        
        # Allowed schemes
        self.allowed_schemes = {'http', 'https'}
        
        # Allowed ports (None = all ports)
        self.allowed_ports = None  # Set to list of ports if needed
    
    def _is_private_ip(self, ip_str: str) -> bool:
        """Check if IP is private or reserved."""
        try:
            ip = ipaddress.ip_address(ip_str)
            
            # Check if in blocked networks
            for network in self.blocked_networks:
                if ip in network:
                    return True
            
            return False
        except ValueError:
            return False
    
    def _is_metadata_ip(self, ip_str: str) -> bool:
        """Check if IP is a cloud metadata endpoint."""
        return ip_str in self.blocked_metadata_ips
    
    def _resolve_hostname(self, hostname: str) -> List[str]:
        """Resolve hostname to IP addresses."""
        try:
            ips = socket.getaddrinfo(hostname, None)
            return list(set([ip[4][0] for ip in ips]))
        except socket.gaierror as e:
            logger.error(f"DNS resolution failed for {hostname}: {e}")
            return []
        except Exception as e:
            logger.error(f"Unexpected error resolving {hostname}: {e}")
            return []
    
    def validate_url(self, url: str) -> SSRFResult:
        """Validate URL for SSRF attacks."""
        result = SSRFResult(is_safe=False, reason="", resolved_ips=[])
        
        try:
            parsed = urlparse(url)
            
            # Check scheme
            if parsed.scheme.lower() not in self.allowed_schemes:
                result.reason = f"Blocked scheme: {parsed.scheme}"
                logger.warning(f"SSRF attempt with blocked scheme: {url}")
                return result
            
            # Check port
            if self.allowed_ports is not None:
                if parsed.port and parsed.port not in self.allowed_ports:
                    result.reason = f"Blocked port: {parsed.port}"
                    logger.warning(f"SSRF attempt with blocked port: {url}")
                    return result
            
            # Get hostname
            hostname = parsed.hostname
            if not hostname:
                result.reason = "Invalid URL: no hostname"
                return result
            
            # Resolve hostname
            ips = self._resolve_hostname(hostname)
            result.resolved_ips = ips
            
            if not ips:
                result.reason = "DNS resolution failed"
                return result
            
            # Check each resolved IP
            for ip in ips:
                # Check if metadata endpoint
                if self._is_metadata_ip(ip):
                    result.reason = f"Blocked metadata endpoint: {ip}"
                    result.blocked_ip = ip
                    logger.warning(f"SSRF attempt to metadata endpoint: {url} -> {ip}")
                    return result
                
                # Check if private/reserved IP
                if self._is_private_ip(ip):
                    result.reason = f"Blocked private/reserved IP: {ip}"
                    result.blocked_ip = ip
                    logger.warning(f"SSRF attempt to private IP: {url} -> {ip}")
                    return result
            
            # All checks passed
            result.is_safe = True
            result.reason = "URL is safe"
            return result
            
        except Exception as e:
            result.reason = f"Validation error: {e}"
            logger.error(f"SSRF validation error for {url}: {e}")
            return result
    
    def validate_redirect(self, original_url: str, redirect_url: str) -> SSRFResult:
        """Validate redirect URL to prevent SSRF via redirects."""
        # First validate the redirect URL itself
        result = self.validate_url(redirect_url)
        
        if not result.is_safe:
            return result
        
        # Additional check: ensure redirect doesn't point to internal resources
        # This is already covered by validate_url, but we can add more checks here
        
        return result


# Global protector instance
_ssrf_protector = SSRFProtector()


def get_ssrf_protector() -> SSRFProtector:
    """Get the global SSRF protector."""
    return _ssrf_protector


def validate_url_ssrf(url: str) -> SSRFResult:
    """Validate URL for SSRF attacks."""
    return _ssrf_protector.validate_url(url)
