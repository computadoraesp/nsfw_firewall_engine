"""CSRF (Cross-Site Request Forgery) protection with token validation."""

from __future__ import annotations

import logging
import secrets
import hashlib
import hmac
import threading
import time
from typing import Optional, Tuple
from dataclasses import dataclass
from fastapi import Request, Response

logger = logging.getLogger("nsfw_engine.core.csrf_protection")


@dataclass
class CSRFToken:
    """CSRF token information."""
    token: str
    session_id: str
    timestamp: float
    expires_at: float


class CSRFProtector:
    """CSRF protection with token generation and validation."""
    
    def __init__(self, secret_key: str = "change-this-in-production", token_expiry: int = 3600):
        self.secret_key = secret_key.encode()
        self.token_expiry = token_expiry  # seconds
        self.tokens: dict[str, CSRFToken] = {}
        self._lock = threading.RLock()
    
    def generate_token(self, session_id: str) -> str:
        """Generate a CSRF token for a session."""
        # Generate random token
        random_part = secrets.token_urlsafe(32)
        
        # Create signature
        timestamp = time.time()
        message = f"{session_id}:{timestamp}:{random_part}"
        signature = hmac.new(
            self.secret_key,
            message.encode(),
            hashlib.sha256
        ).hexdigest()
        
        # Combine token
        token = f"{random_part}.{timestamp}.{signature}"
        
        # Store token
        with self._lock:
            self.tokens[token] = CSRFToken(
                token=token,
                session_id=session_id,
                timestamp=timestamp,
                expires_at=timestamp + self.token_expiry
            )
        
        return token
    
    def validate_token(self, token: str, session_id: str) -> Tuple[bool, Optional[str]]:
        """Validate a CSRF token."""
        if not token:
            return False, "No token provided"
        
        # Check if token exists and read it atomically
        with self._lock:
            if token not in self.tokens:
                return False, "Invalid token"
            stored_token = self.tokens[token]

            # Check session match
            if stored_token.session_id != session_id:
                return False, "Session mismatch"

            # Check expiry
            if time.time() > stored_token.expires_at:
                # Remove expired token
                del self.tokens[token]
                return False, "Token expired"
        
        # Verify signature. The float timestamp itself contains a dot, so
        # split off the random part first and the signature from the right.
        try:
            random_part, rest = token.split('.', 1)
            timestamp_str, signature = rest.rsplit('.', 1)
            timestamp = float(timestamp_str)
        except (ValueError, AttributeError):
            return False, "Invalid token format"
        
        message = f"{session_id}:{timestamp}:{random_part}"
        expected_signature = hmac.new(
            self.secret_key,
            message.encode(),
            hashlib.sha256
        ).hexdigest()
        
        if not hmac.compare_digest(signature, expected_signature):
            return False, "Invalid signature"
        
        return True, None
    
    def refresh_token(self, token: str, session_id: str) -> Optional[str]:
        """Refresh a CSRF token."""
        is_valid, error = self.validate_token(token, session_id)
        if not is_valid:
            return None
        
        with self._lock:
            # Remove old token
            self.tokens.pop(token, None)
        
        # Generate new token
        return self.generate_token(session_id)
    
    def cleanup_expired_tokens(self):
        """Remove expired tokens."""
        current_time = time.time()
        with self._lock:
            expired_tokens = [
                token for token, csrf_token in self.tokens.items()
                if csrf_token.expires_at < current_time
            ]

            for token in expired_tokens:
                del self.tokens[token]

        if expired_tokens:
            logger.debug(f"Cleaned up {len(expired_tokens)} expired CSRF tokens")


# Global protector instance
_csrf_protector = CSRFProtector()


def get_csrf_protector() -> CSRFProtector:
    """Get the global CSRF protector."""
    return _csrf_protector


def generate_csrf_token(session_id: str) -> str:
    """Generate a CSRF token."""
    return _csrf_protector.generate_token(session_id)


def validate_csrf_token(token: str, session_id: str) -> Tuple[bool, Optional[str]]:
    """Validate a CSRF token."""
    return _csrf_protector.validate_token(token, session_id)


def set_csrf_cookie(response: Response, session_id: str):
    """Set CSRF token in cookie."""
    token = generate_csrf_token(session_id)
    response.set_cookie(
        key="csrf_token",
        value=token,
        httponly=True,
        secure=True,
        samesite="strict",
        max_age=3600
    )
    return token


def validate_csrf_request(request: Request) -> Tuple[bool, Optional[str]]:
    """Validate CSRF token from request."""
    # Get session ID from cookie or header
    session_id = request.cookies.get("session_id", "")
    if not session_id:
        session_id = request.headers.get("X-Session-ID", "")
    
    if not session_id:
        return False, "No session ID"
    
    # Get token from header or form data
    token = request.headers.get("X-CSRF-Token", "")
    if not token:
        # Try to get from form data
        try:
            form_data = request.state.form_data
            token = form_data.get("csrf_token", "")
        except Exception:
            pass
    
    if not token:
        return False, "No CSRF token"
    
    return validate_csrf_token(token, session_id)
