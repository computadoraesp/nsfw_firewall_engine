"""CrowdSec integration for collaborative IP blocking."""

from __future__ import annotations

import logging
import threading
import httpx
from typing import Optional, List, Dict
from dataclasses import dataclass
from datetime import datetime, timedelta

logger = logging.getLogger("nsfw_engine.core.crowdsec")


@dataclass
class CrowdSecAlert:
    """CrowdSec alert information."""
    ip: str
    reason: str
    timestamp: datetime
    scenario: str = ""
    severity: str = "medium"


class CrowdSecClient:
    """Client for CrowdSec API integration."""
    
    def __init__(self, api_url: str = "http://localhost:8080", api_key: str = ""):
        self.api_url = api_url.rstrip('/')
        self.api_key = api_key
        self.enabled = bool(api_key)
        self.blocked_ips: Dict[str, datetime] = {}  # IP -> block expiry
        self.block_duration = timedelta(hours=24)
        self._lock = threading.RLock()
    
    def is_enabled(self) -> bool:
        """Check if CrowdSec integration is enabled."""
        return self.enabled
    
    def is_ip_blocked(self, ip: str) -> bool:
        """Check if IP is currently blocked."""
        with self._lock:
            if ip not in self.blocked_ips:
                return False

            expiry = self.blocked_ips[ip]
            if datetime.now() > expiry:
                # Expired, remove from cache
                del self.blocked_ips[ip]
                return False

            return True
    
    def report_alert(self, ip: str, reason: str, scenario: str = "nsfw_firewall", severity: str = "medium") -> bool:
        """Report an alert to CrowdSec."""
        if not self.enabled:
            logger.debug("CrowdSec integration disabled")
            return False
        
        try:
            headers = {
                "Content-Type": "application/json",
                "X-Api-Key": self.api_key
            }
            
            payload = {
                "ip": ip,
                "reason": reason,
                "scenario": scenario,
                "severity": severity,
                "timestamp": datetime.now().isoformat()
            }
            
            response = httpx.post(
                f"{self.api_url}/v1/alerts",
                json=payload,
                headers=headers,
                timeout=5.0
            )
            
            if response.status_code in (200, 201):
                logger.info(f"Reported alert to CrowdSec: {ip} - {reason}")
                return True
            else:
                logger.warning(f"CrowdSec API error: {response.status_code} - {response.text}")
                return False
                
        except Exception as e:
            logger.error(f"Failed to report to CrowdSec: {e}")
            return False
    
    def check_ip_blocked(self, ip: str) -> bool:
        """Check if IP is blocked by CrowdSec."""
        if not self.enabled:
            return False
        
        # Check local cache first
        if self.is_ip_blocked(ip):
            return True
        
        try:
            headers = {
                "X-Api-Key": self.api_key
            }
            
            response = httpx.get(
                f"{self.api_url}/v1/decisions",
                params={"ip": ip, "type": "ban"},
                headers=headers,
                timeout=5.0
            )
            
            if response.status_code == 200:
                data = response.json()
                # Check if there's an active ban decision
                if data.get("decisions"):
                    # Cache the block
                    with self._lock:
                        self.blocked_ips[ip] = datetime.now() + self.block_duration
                    logger.info(f"IP {ip} is blocked by CrowdSec")
                    return True
            
            return False
            
        except Exception as e:
            logger.error(f"Failed to check CrowdSec: {e}")
            return False
    
    def block_ip(self, ip: str, reason: str, duration_hours: int = 24):
        """Manually block an IP."""
        if not self.enabled:
            return False
        
        try:
            headers = {
                "Content-Type": "application/json",
                "X-Api-Key": self.api_key
            }
            
            payload = {
                "ip": ip,
                "reason": reason,
                "duration": duration_hours
            }
            
            response = httpx.post(
                f"{self.api_url}/v1/decisions",
                json=payload,
                headers=headers,
                timeout=5.0
            )
            
            if response.status_code in (200, 201):
                with self._lock:
                    self.blocked_ips[ip] = datetime.now() + timedelta(hours=duration_hours)
                logger.info(f"Blocked IP {ip} for {duration_hours} hours")
                return True
            else:
                logger.warning(f"Failed to block IP: {response.status_code}")
                return False
                
        except Exception as e:
            logger.error(f"Failed to block IP: {e}")
            return False


# Global client instance
_crowdsec_client: Optional[CrowdSecClient] = None


def get_crowdsec_client() -> CrowdSecClient:
    """Get the global CrowdSec client."""
    global _crowdsec_client
    if _crowdsec_client is None:
        # Initialize from config or environment
        import os
        api_url = os.getenv("CROWDSEC_API_URL", "http://localhost:8080")
        api_key = os.getenv("CROWDSEC_API_KEY", "")
        _crowdsec_client = CrowdSecClient(api_url, api_key)
    return _crowdsec_client


def init_crowdsec(api_url: str, api_key: str) -> CrowdSecClient:
    """Initialize CrowdSec client with custom config."""
    global _crowdsec_client
    _crowdsec_client = CrowdSecClient(api_url, api_key)
    return _crowdsec_client


def is_ip_blocked(ip: str) -> bool:
    """Check if IP is blocked by CrowdSec."""
    return get_crowdsec_client().check_ip_blocked(ip)


def report_alert(ip: str, reason: str, scenario: str = "nsfw_firewall", severity: str = "medium") -> bool:
    """Report an alert to CrowdSec."""
    return get_crowdsec_client().report_alert(ip, reason, scenario, severity)
