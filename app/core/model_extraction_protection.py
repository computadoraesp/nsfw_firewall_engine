"""Model extraction protection with rate limiting and query obfuscation."""

from __future__ import annotations

import logging
import threading
import time
import hashlib
import random
from typing import Dict, Optional, Tuple, List
from dataclasses import dataclass
from collections import defaultdict

logger = logging.getLogger("nsfw_engine.core.model_extraction_protection")


@dataclass
class RateLimitConfig:
    """Rate limiting configuration."""
    max_requests: int = 100  # Max requests per window
    window_seconds: int = 60  # Window size in seconds
    burst_limit: int = 20  # Max burst requests


@dataclass
class QueryPattern:
    """Track query patterns for extraction detection."""
    query_hash: str
    timestamp: float
    response_hash: str
    client_id: str


class ModelExtractionProtector:
    """Protects against model extraction attacks."""
    
    def __init__(self):
        # Rate limiting per client
        self.client_requests: Dict[str, List[float]] = defaultdict(list)
        self.rate_limit_config = RateLimitConfig()
        
        # Query pattern tracking
        self.query_patterns: List[QueryPattern] = []
        self.pattern_window_seconds = 300  # 5 minutes
        self.max_patterns_per_client = 1000
        
        # Suspicious pattern thresholds
        self.suspicious_query_rate = 0.8  # 80% unique queries
        self.suspicious_response_variance = 0.1  # Low variance in responses
        self.suspicious_time_pattern = 0.9  # Very regular timing
        
        # Query obfuscation
        self.obfuscation_enabled = True
        self.obfuscation_noise_level = 0.01  # 1% noise

        # Serialises access to client_requests / query_patterns: sync
        # endpoints run in a threadpool, so check-then-act must be locked.
        self._lock = threading.RLock()
    
    def _hash_query(self, query: bytes) -> str:
        """Hash query for pattern tracking."""
        return hashlib.sha256(query).hexdigest()[:16]
    
    def _hash_response(self, response: bytes) -> str:
        """Hash response for pattern tracking."""
        return hashlib.sha256(response).hexdigest()[:16]
    
    def _clean_old_requests(self, client_id: str):
        """Remove old request timestamps."""
        current_time = time.time()
        cutoff = current_time - self.rate_limit_config.window_seconds
        self.client_requests[client_id] = [
            ts for ts in self.client_requests[client_id] if ts > cutoff
        ]
    
    def check_rate_limit(self, client_id: str) -> Tuple[bool, Optional[str]]:
        """Check if client exceeds rate limit."""
        with self._lock:
            self._clean_old_requests(client_id)

            requests = self.client_requests[client_id]
            current_time = time.time()

            # Check window limit
            if len(requests) >= self.rate_limit_config.max_requests:
                return False, f"Rate limit exceeded: {len(requests)} requests in {self.rate_limit_config.window_seconds}s"

            # Check burst limit (requests in last 5 seconds)
            burst_cutoff = current_time - 5
            burst_count = sum(1 for ts in requests if ts > burst_cutoff)
            if burst_count >= self.rate_limit_config.burst_limit:
                return False, f"Burst limit exceeded: {burst_count} requests in 5s"

            # Add current request
            requests.append(current_time)

            return True, None
    
    def track_query_pattern(self, client_id: str, query: bytes, response: bytes):
        """Track query pattern for extraction detection."""
        if not self.obfuscation_enabled:
            return

        with self._lock:
            # Clean old patterns
            current_time = time.time()
            cutoff = current_time - self.pattern_window_seconds
            self.query_patterns = [
                p for p in self.query_patterns
                if p.timestamp > cutoff and p.client_id == client_id
            ]

            # Add new pattern
            pattern = QueryPattern(
                query_hash=self._hash_query(query),
                timestamp=current_time,
                response_hash=self._hash_response(response),
                client_id=client_id
            )
            self.query_patterns.append(pattern)

            # Limit patterns per client
            client_patterns = [p for p in self.query_patterns if p.client_id == client_id]
            if len(client_patterns) > self.max_patterns_per_client:
                # Remove oldest patterns
                client_patterns.sort(key=lambda p: p.timestamp)
                to_remove = len(client_patterns) - self.max_patterns_per_client
                removed = set(id(p) for p in client_patterns[:to_remove])
                self.query_patterns = [p for p in self.query_patterns if id(p) not in removed]
    
    def detect_extraction_attack(self, client_id: str) -> Tuple[bool, float, List[str]]:
        """Detect if client is attempting model extraction."""
        indicators = []
        suspicion_score = 0.0
        
        # Get client patterns
        with self._lock:
            current_time = time.time()
            cutoff = current_time - self.pattern_window_seconds
            client_patterns = [
                p for p in self.query_patterns
                if p.client_id == client_id and p.timestamp > cutoff
            ]

        if len(client_patterns) < 10:
            return False, 0.0, indicators
        
        # Check unique query ratio
        unique_queries = len(set(p.query_hash for p in client_patterns))
        unique_ratio = unique_queries / len(client_patterns)
        
        if unique_ratio > self.suspicious_query_rate:
            suspicion_score += 0.3
            indicators.append(f"High unique query ratio: {unique_ratio:.2f}")
        
        # Check response variance
        unique_responses = len(set(p.response_hash for p in client_patterns))
        response_variance = unique_responses / len(client_patterns)
        
        if response_variance < self.suspicious_response_variance:
            suspicion_score += 0.2
            indicators.append(f"Low response variance: {response_variance:.2f}")
        
        # Check timing pattern
        timestamps = sorted([p.timestamp for p in client_patterns])
        if len(timestamps) > 1:
            intervals = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
            if intervals:
                mean_interval = sum(intervals) / len(intervals)
                std_interval = (sum((x - mean_interval)**2 for x in intervals) / len(intervals))**0.5
                cv = std_interval / mean_interval if mean_interval > 0 else 0
                
                if cv < 0.1:  # Very regular timing
                    suspicion_score += 0.3
                    indicators.append(f"Regular timing pattern: CV={cv:.3f}")
        
        # Check request rate
        with self._lock:
            requests = list(self.client_requests[client_id])
        if len(requests) > self.rate_limit_config.max_requests * 0.8:
            suspicion_score += 0.2
            indicators.append(f"High request rate: {len(requests)} requests")
        
        suspicion_score = min(1.0, suspicion_score)
        is_attack = suspicion_score > 0.5
        
        return is_attack, suspicion_score, indicators
    
    def obfuscate_response(self, response: bytes) -> bytes:
        """Add noise to response to prevent model extraction."""
        if not self.obfuscation_enabled:
            return response
        
        try:
            # Add random noise to response bytes
            # This is a simple obfuscation - in production use more sophisticated methods
            noise_level = self.obfuscation_noise_level
            
            # Convert to bytearray for mutation
            response_bytes = bytearray(response)
            
            # Add random mutations
            num_mutations = int(len(response_bytes) * noise_level)
            for _ in range(num_mutations):
                pos = random.randint(0, len(response_bytes) - 1)
                # Add small random offset (±1)
                response_bytes[pos] = (response_bytes[pos] + random.randint(-1, 1)) % 256
            
            return bytes(response_bytes)
            
        except Exception as e:
            logger.error(f"Response obfuscation failed: {e}")
            return response
    
    def get_client_stats(self, client_id: str) -> Dict:
        """Get statistics for a client."""
        with self._lock:
            self._clean_old_requests(client_id)

            current_time = time.time()
            cutoff = current_time - self.pattern_window_seconds
            client_patterns = [
                p for p in self.query_patterns
                if p.client_id == client_id and p.timestamp > cutoff
            ]

            return {
                "requests_in_window": len(self.client_requests[client_id]),
                "unique_queries": len(set(p.query_hash for p in client_patterns)),
                "total_queries": len(client_patterns),
                "pattern_window_seconds": self.pattern_window_seconds
            }


# Global protector instance
_extraction_protector = ModelExtractionProtector()


def get_extraction_protector() -> ModelExtractionProtector:
    """Get the global extraction protector."""
    return _extraction_protector


def check_rate_limit(client_id: str) -> Tuple[bool, Optional[str]]:
    """Check rate limit for client."""
    return _extraction_protector.check_rate_limit(client_id)


def track_query_pattern(client_id: str, query: bytes, response: bytes):
    """Track query pattern."""
    _extraction_protector.track_query_pattern(client_id, query, response)


def detect_extraction_attack(client_id: str) -> Tuple[bool, float, List[str]]:
    """Detect model extraction attack."""
    return _extraction_protector.detect_extraction_attack(client_id)


def obfuscate_response(response: bytes) -> bytes:
    """Obfuscate response to prevent extraction."""
    return _extraction_protector.obfuscate_response(response)
