"""Path traversal protection with canonicalization and filesystem sandboxing."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Optional, List, Tuple
from dataclasses import dataclass

logger = logging.getLogger("nsfw_engine.core.path_traversal_protection")


@dataclass
class PathValidationResult:
    """Result of path validation."""
    is_safe: bool
    canonical_path: str
    threats_detected: List[str]
    error: Optional[str] = None


class PathTraversalProtector:
    """Protects against path traversal attacks."""
    
    def __init__(self, allowed_directories: Optional[List[str]] = None):
        # Allowed directories for file operations
        self.allowed_directories = allowed_directories or ['/tmp', '/var/tmp', '/app/uploads']
        
        # Convert to absolute paths
        self.allowed_paths = [os.path.abspath(d) for d in self.allowed_directories]
        
        # Dangerous path patterns
        self.dangerous_patterns = [
            r'\.\.',  # Parent directory
            r'\.\./',  # Unix path traversal
            r'\.\.\\',  # Windows path traversal
            r'/etc/',  # System config
            r'/proc/',  # Process info
            r'/sys/',  # System info
            r'/dev/',  # Device files
            r'/root/',  # Root directory
            r'/home/',  # Home directories
            r'\x00',  # Null byte
            r'%2e%2e',  # URL encoded ..
            r'%2f',  # URL encoded /
            r'%5c',  # URL encoded \
        ]
        
        # Compile patterns
        self.compiled_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in self.dangerous_patterns]
        
        # Sensitive file patterns
        self.sensitive_files = [
            '.env', '.git', '.ssh', '.aws', '.config', 'password', 'secret',
            'credential', 'token', 'key', 'private', 'id_rsa', 'id_dsa'
        ]
    
    def canonicalize_path(self, path: str) -> str:
        """Canonicalize path to resolve .., symlinks, etc."""
        try:
            # Convert to absolute path
            abs_path = os.path.abspath(path)
            
            # Resolve symlinks
            real_path = os.path.realpath(abs_path)
            
            return real_path
        except Exception as e:
            logger.error(f"Path canonicalization failed for {path}: {e}")
            return path
    
    def _detect_traversal_patterns(self, path: str) -> List[str]:
        """Detect path traversal patterns."""
        threats = []
        
        for pattern in self.compiled_patterns:
            if pattern.search(path):
                threats.append(f"Dangerous pattern: {pattern.pattern}")
        
        return threats
    
    def _is_within_allowed_directories(self, path: str) -> bool:
        """Check if path is within allowed directories."""
        canonical_path = self.canonicalize_path(path)
        
        for allowed_path in self.allowed_paths:
            # Check if canonical_path is within allowed_path
            if canonical_path.startswith(allowed_path):
                return True
        
        return False
    
    def _is_sensitive_file(self, path: str) -> bool:
        """Check if path points to sensitive file."""
        path_lower = path.lower()
        
        for sensitive in self.sensitive_files:
            if sensitive in path_lower:
                return True
        
        return False
    
    def _validate_path_format(self, path: str) -> Tuple[bool, List[str]]:
        """Validate path format."""
        threats = []
        
        # Check for null bytes
        if '\x00' in path:
            threats.append("Null byte in path")
        
        # Check for excessive length
        if len(path) > 4096:
            threats.append("Path too long")
        
        # Check for invalid characters
        invalid_chars = ['<', '>', '|', '?', '*', '"']
        for char in invalid_chars:
            if char in path:
                threats.append(f"Invalid character: {char}")
        
        return len(threats) == 0, threats
    
    def validate_path(self, path: str, operation: str = "read") -> PathValidationResult:
        """Validate path for security."""
        result = PathValidationResult(
            is_safe=False,
            canonical_path="",
            threats_detected=[]
        )
        
        # Validate path format
        format_safe, format_threats = self._validate_path_format(path)
        result.threats_detected.extend(format_threats)
        
        # Detect traversal patterns
        traversal_threats = self._detect_traversal_patterns(path)
        result.threats_detected.extend(traversal_threats)
        
        # Canonicalize path
        canonical_path = self.canonicalize_path(path)
        result.canonical_path = canonical_path
        
        # Check if within allowed directories
        if not self._is_within_allowed_directories(canonical_path):
            result.threats_detected.append("Path outside allowed directories")
        
        # Check for sensitive files
        if self._is_sensitive_file(canonical_path):
            result.threats_detected.append("Sensitive file access attempted")
        
        # Check if path exists (for read operations)
        if operation == "read" and not os.path.exists(canonical_path):
            result.threats_detected.append("File does not exist")
        
        # Check file permissions (for write operations)
        if operation == "write":
            parent_dir = os.path.dirname(canonical_path)
            if not os.access(parent_dir, os.W_OK):
                result.threats_detected.append("No write permission to directory")
        
        # Final safety check
        result.is_safe = len(result.threats_detected) == 0
        
        if not result.is_safe:
            result.error = f"Path rejected: {len(result.threats_detected)} threats detected"
        
        return result
    
    def secure_file_read(self, path: str) -> Tuple[bool, Optional[bytes], Optional[str]]:
        """Securely read file with path validation."""
        # Validate path
        validation = self.validate_path(path, "read")
        if not validation.is_safe:
            return False, None, validation.error
        
        try:
            # Read file
            with open(validation.canonical_path, 'rb') as f:
                data = f.read()
            return True, data, None
        except Exception as e:
            logger.error(f"File read failed for {path}: {e}")
            return False, None, f"File read error: {e}"
    
    def secure_file_write(self, path: str, data: bytes) -> Tuple[bool, Optional[str]]:
        """Securely write file with path validation."""
        # Validate path
        validation = self.validate_path(path, "write")
        if not validation.is_safe:
            return False, validation.error
        
        try:
            # Ensure directory exists
            os.makedirs(os.path.dirname(validation.canonical_path), exist_ok=True)
            
            # Write file
            with open(validation.canonical_path, 'wb') as f:
                f.write(data)
            return True, None
        except Exception as e:
            logger.error(f"File write failed for {path}: {e}")
            return False, f"File write error: {e}"
    
    def secure_file_delete(self, path: str) -> Tuple[bool, Optional[str]]:
        """Securely delete file with path validation."""
        # Validate path
        validation = self.validate_path(path, "write")
        if not validation.is_safe:
            return False, validation.error
        
        try:
            # Delete file
            os.remove(validation.canonical_path)
            return True, None
        except Exception as e:
            logger.error(f"File delete failed for {path}: {e}")
            return False, f"File delete error: {e}"
    
    def get_safe_path(self, user_path: str, base_dir: str = "/tmp") -> Optional[str]:
        """Get safe path within allowed directory."""
        # Canonicalize base directory
        base_canonical = self.canonicalize_path(base_dir)
        
        # Join with user path
        full_path = os.path.join(base_canonical, user_path)
        
        # Canonicalize full path
        canonical_path = self.canonicalize_path(full_path)
        
        # Check if within base directory
        if not canonical_path.startswith(base_canonical):
            return None
        
        return canonical_path


# Global protector instance
_path_traversal_protector = PathTraversalProtector()


def get_path_traversal_protector() -> PathTraversalProtector:
    """Get the global path traversal protector."""
    return _path_traversal_protector


def validate_path(path: str, operation: str = "read") -> PathValidationResult:
    """Validate path for security."""
    return _path_traversal_protector.validate_path(path, operation)


def secure_file_read(path: str) -> Tuple[bool, Optional[bytes], Optional[str]]:
    """Securely read file."""
    return _path_traversal_protector.secure_file_read(path)


def secure_file_write(path: str, data: bytes) -> Tuple[bool, Optional[str]]:
    """Securely write file."""
    return _path_traversal_protector.secure_file_write(path, data)


def get_safe_path(user_path: str, base_dir: str = "/tmp") -> Optional[str]:
    """Get safe path within allowed directory."""
    return _path_traversal_protector.get_safe_path(user_path, base_dir)
