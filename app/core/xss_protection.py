"""Enhanced XSS protection with comprehensive sanitization."""

from __future__ import annotations

import logging
import re
import html
from typing import List, Tuple, Optional
from dataclasses import dataclass

logger = logging.getLogger("nsfw_engine.core.xss_protection")


@dataclass
class XSSAnalysisResult:
    """Result of XSS analysis."""
    is_safe: bool
    threats_detected: List[str]
    sanitized_content: str
    risk_score: float


class XSSProtector:
    """Enhanced XSS protection with comprehensive sanitization."""
    
    def __init__(self):
        # XSS patterns to detect
        self.xss_patterns = [
            # Script tags
            r'<script[^>]*>.*?</script>',
            r'<script[^>]*>',
            # Event handlers
            r'on\w+\s*=',
            r'onclick\s*=',
            r'onerror\s*=',
            r'onload\s*=',
            r'onmouseover\s*=',
            # JavaScript URLs
            r'javascript:',
            r'vbscript:',
            r'data:text/html',
            # iframe/object/embed
            r'<iframe[^>]*>',
            r'<object[^>]*>',
            r'<embed[^>]*>',
            # Form actions
            r'<form[^>]*action\s*=[^>]*javascript:',
            # Meta refresh
            r'<meta[^>]*http-equiv\s*=[^>]*refresh[^>]*url\s*=[^>]*javascript:',
            # Expression (IE)
            r'expression\s*\(',
            # Import
            r'@import',
            # Behavior (IE)
            r'behavior\s*:',
            # Binding (IE)
            r'binding\s*:',
            # -moz-binding
            r'-moz-binding',
        ]
        
        # Compile patterns
        self.compiled_patterns = [re.compile(pattern, re.IGNORECASE | re.DOTALL) for pattern in self.xss_patterns]
        
        # Dangerous tags to remove
        self.dangerous_tags = [
            'script', 'iframe', 'object', 'embed', 'applet',
            'form', 'input', 'button', 'select', 'textarea',
            'link', 'meta', 'base', 'frame', 'frameset', 'noframes'
        ]
    
    def detect_xss(self, content: str) -> Tuple[bool, List[str]]:
        """Detect XSS threats in content."""
        threats = []
        content_lower = content.lower()
        
        for i, pattern in enumerate(self.compiled_patterns):
            if pattern.search(content):
                threats.append(f"Pattern {i}: {self.xss_patterns[i]}")
        
        # Check for dangerous tags
        for tag in self.dangerous_tags:
            if f'<{tag}' in content_lower or f'</{tag}' in content_lower:
                threats.append(f"Dangerous tag: {tag}")
        
        # Check for encoded XSS
        if self._has_encoded_xss(content):
            threats.append("Encoded XSS detected")
        
        # Check for unicode XSS
        if self._has_unicode_xss(content):
            threats.append("Unicode XSS detected")
        
        return len(threats) > 0, threats
    
    def _has_encoded_xss(self, content: str) -> bool:
        """Check for encoded XSS patterns."""
        # Check for HTML entities
        if '&lt;' in content or '&gt;' in content or '&amp;' in content:
            decoded = html.unescape(content)
            if '<script' in decoded.lower() or 'javascript:' in decoded.lower():
                return True
        
        # Check for URL encoding
        if '%3C' in content or '%3E' in content or '%3A' in content:
            try:
                from urllib.parse import unquote
                decoded = unquote(content)
                if '<script' in decoded.lower() or 'javascript:' in decoded.lower():
                    return True
            except:
                pass
        
        return False
    
    def _has_unicode_xss(self, content: str) -> bool:
        """Check for unicode-based XSS."""
        # Check for null bytes
        if '\x00' in content:
            return True
        
        # Check for control characters
        for char in content:
            if ord(char) < 32 and char not in '\n\r\t':
                return True
        
        return False
    
    def sanitize(self, content: str) -> str:
        """Sanitize content by removing XSS threats."""
        sanitized = content
        
        # Remove dangerous tags
        for tag in self.dangerous_tags:
            # Remove opening and closing tags
            sanitized = re.sub(f'<{tag}[^>]*>', '', sanitized, flags=re.IGNORECASE)
            sanitized = re.sub(f'</{tag}[^>]*>', '', sanitized, flags=re.IGNORECASE)
        
        # Remove event handlers
        sanitized = re.sub(r'\s+on\w+\s*=\s*["\'][^"\']*["\']', '', sanitized, flags=re.IGNORECASE)
        sanitized = re.sub(r'\s+on\w+\s*=\s*[^\s>]+', '', sanitized, flags=re.IGNORECASE)
        
        # Remove javascript: URLs
        sanitized = re.sub(r'javascript:', '', sanitized, flags=re.IGNORECASE)
        sanitized = re.sub(r'vbscript:', '', sanitized, flags=re.IGNORECASE)
        sanitized = re.sub(r'data:text/html', '', sanitized, flags=re.IGNORECASE)
        
        # Remove expression()
        sanitized = re.sub(r'expression\s*\([^)]*\)', '', sanitized, flags=re.IGNORECASE)
        
        # Remove @import
        sanitized = re.sub(r'@import[^;]+;', '', sanitized, flags=re.IGNORECASE)
        
        # Remove behavior, binding, -moz-binding
        sanitized = re.sub(r'behavior\s*:[^;]+;', '', sanitized, flags=re.IGNORECASE)
        sanitized = re.sub(r'binding\s*:[^;]+;', '', sanitized, flags=re.IGNORECASE)
        sanitized = re.sub(r'-moz-binding\s*:[^;]+;', '', sanitized, flags=re.IGNORECASE)
        
        # HTML encode remaining content
        sanitized = html.escape(sanitized)
        
        return sanitized
    
    def analyze(self, content: str) -> XSSAnalysisResult:
        """Analyze content for XSS threats and sanitize."""
        has_threat, threats = self.detect_xss(content)
        sanitized = self.sanitize(content) if has_threat else content
        
        # Calculate risk score
        risk_score = min(1.0, len(threats) * 0.2)
        
        return XSSAnalysisResult(
            is_safe=not has_threat,
            threats_detected=threats,
            sanitized_content=sanitized,
            risk_score=risk_score
        )


# Global protector instance
_xss_protector = XSSProtector()


def get_xss_protector() -> XSSProtector:
    """Get the global XSS protector."""
    return _xss_protector


def analyze_xss(content: str) -> XSSAnalysisResult:
    """Analyze content for XSS threats."""
    return _xss_protector.analyze(content)


def sanitize_xss(content: str) -> str:
    """Sanitize content for XSS."""
    return _xss_protector.sanitize(content)
