"""File upload security with type validation, malware scanning, and content verification."""

from __future__ import annotations

import logging
import hashlib
import mimetypes
import io
import os
import re
from typing import Optional, List, Tuple, BinaryIO
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger("nsfw_engine.core.file_upload_security")


class FileType(Enum):
    """Allowed file types."""
    IMAGE_JPEG = "image/jpeg"
    IMAGE_PNG = "image/png"
    IMAGE_GIF = "image/gif"
    IMAGE_WEBP = "image/webp"
    IMAGE_BMP = "image/bmp"
    IMAGE_TIFF = "image/tiff"
    APPLICATION_PDF = "application/pdf"
    TEXT_PLAIN = "text/plain"
    APPLICATION_JSON = "application/json"


@dataclass
class FileUploadResult:
    """Result of file upload validation."""
    is_safe: bool
    file_type: Optional[FileType]
    threats_detected: List[str]
    file_hash: str
    file_size: int
    mime_type: str
    error: Optional[str] = None


class FileUploadSecurity:
    """Comprehensive file upload security validation."""
    
    def __init__(self):
        # File size limits (in bytes)
        self.max_file_size = 10 * 1024 * 1024  # 10MB
        self.max_image_size = 5 * 1024 * 1024   # 5MB for images
        self.max_pdf_size = 20 * 1024 * 1024    # 20MB for PDFs
        
        # Allowed MIME types
        self.allowed_mime_types = {ft.value for ft in FileType}
        
        # Magic numbers for file type detection
        self.magic_numbers = {
            b'\xff\xd8\xff': 'image/jpeg',
            b'\x89PNG\r\n\x1a\n': 'image/png',
            b'GIF87a': 'image/gif',
            b'GIF89a': 'image/gif',
            b'RIFF': 'image/webp',
            b'BM': 'image/bmp',
            b'II*\x00': 'image/tiff',
            b'MM\x00*': 'image/tiff',
            b'%PDF': 'application/pdf',
        }
        
        # Dangerous file extensions
        self.dangerous_extensions = {
            '.exe', '.bat', '.cmd', '.com', '.pif', '.scr', '.vbs', '.js',
            '.jar', '.app', '.deb', '.rpm', '.dmg', '.pkg', '.msi', '.dll',
            '.so', '.dylib', '.elf', '.bin', '.dat', '.tmp', '.temp'
        }
        
        # Suspicious patterns in filenames
        self.suspicious_patterns = [
            r'\.\./', r'\.\.\\', r'/etc/', r'/proc/', r'/sys/',
            r'cmd\.exe', r'powershell', r'bash', r'sh -c',
            r'\$\(', r'`.*`', r';.*rm', r'|.*sh'
        ]
        
        # Compile patterns
        self.compiled_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in self.suspicious_patterns]
    
    def _calculate_hash(self, data: bytes) -> str:
        """Calculate SHA-256 hash of file."""
        return hashlib.sha256(data).hexdigest()
    
    def _detect_file_type_by_magic(self, data: bytes) -> Optional[str]:
        """Detect file type using magic numbers."""
        for magic, mime_type in self.magic_numbers.items():
            if data.startswith(magic):
                return mime_type
        return None
    
    def _detect_file_type_by_extension(self, filename: str) -> Optional[str]:
        """Detect file type using extension."""
        ext = os.path.splitext(filename)[1].lower()
        mime_type, _ = mimetypes.guess_type(filename)
        return mime_type
    
    def _validate_file_size(self, size: int, mime_type: str) -> Tuple[bool, Optional[str]]:
        """Validate file size limits."""
        if size > self.max_file_size:
            return False, f"File too large: {size} bytes (max: {self.max_file_size})"
        
        # Specific limits for certain types
        if mime_type.startswith('image/') and size > self.max_image_size:
            return False, f"Image too large: {size} bytes (max: {self.max_image_size})"
        
        if mime_type == 'application/pdf' and size > self.max_pdf_size:
            return False, f"PDF too large: {size} bytes (max: {self.max_pdf_size})"
        
        return True, None
    
    def _validate_filename(self, filename: str) -> Tuple[bool, List[str]]:
        """Validate filename for security issues."""
        threats = []
        
        # Check for dangerous extensions
        ext = os.path.splitext(filename)[1].lower()
        if ext in self.dangerous_extensions:
            threats.append(f"Dangerous file extension: {ext}")
        
        # Check for path traversal
        if '..' in filename or '/' in filename or '\\' in filename:
            threats.append("Path traversal attempt in filename")
        
        # Check for suspicious patterns
        for pattern in self.compiled_patterns:
            if pattern.search(filename):
                threats.append(f"Suspicious pattern in filename: {pattern.pattern}")
        
        # Check filename length
        if len(filename) > 255:
            threats.append("Filename too long")
        
        # Check for null bytes
        if '\x00' in filename:
            threats.append("Null byte in filename")
        
        return len(threats) == 0, threats
    
    def _validate_mime_type(self, mime_type: str) -> Tuple[bool, Optional[str]]:
        """Validate MIME type is allowed."""
        if mime_type not in self.allowed_mime_types:
            return False, f"MIME type not allowed: {mime_type}"
        return True, None
    
    def _validate_file_content(self, data: bytes, mime_type: str) -> Tuple[bool, List[str]]:
        """Validate file content based on type."""
        threats = []
        
        # Check for polyglot files (files that are valid in multiple formats)
        if self._is_polyglot(data):
            threats.append("Polyglot file detected")
        
        # Check for embedded scripts in images
        if mime_type.startswith('image/'):
            if self._has_embedded_script(data):
                threats.append("Embedded script in image")
        
        # Check for PDF with JavaScript
        if mime_type == 'application/pdf':
            if self._pdf_has_javascript(data):
                threats.append("PDF contains JavaScript")
        
        # Check for archive bombs (highly compressed files)
        if self._is_archive_bomb(data):
            threats.append("Potential archive bomb")
        
        return len(threats) == 0, threats
    
    def _is_polyglot(self, data: bytes) -> bool:
        """Detect polyglot files."""
        # Check for multiple magic numbers at different offsets
        magic_count = 0
        for magic, _ in self.magic_numbers.items():
            if data.startswith(magic):
                magic_count += 1
        
        return magic_count > 1
    
    def _has_embedded_script(self, data: bytes) -> bool:
        """Check for embedded scripts in images."""
        # Look for script tags or JavaScript patterns
        script_patterns = [b'<script', b'javascript:', b'onerror=', b'onload=']
        for pattern in script_patterns:
            if pattern in data.lower():
                return True
        return False
    
    def _pdf_has_javascript(self, data: bytes) -> bool:
        """Check if PDF contains JavaScript."""
        js_patterns = [b'/JavaScript', b'/JS', b'/OpenAction', b'/AA']
        for pattern in js_patterns:
            if pattern in data:
                return True
        return False
    
    def _is_archive_bomb(self, data: bytes) -> bool:
        """Detect potential archive bombs."""
        # Simple heuristic: check compression ratio
        # In production, use more sophisticated detection
        if len(data) > 0:
            # Check for high compression indicators
            if data.count(b'\x00') > len(data) * 0.5:
                return True
        return False
    
    def scan_for_malware(self, data: bytes) -> Tuple[bool, List[str]]
        """Scan file for malware (placeholder for ClamAV integration)."""
        threats = []
        
        # Check for known malware signatures (simplified)
        malware_signatures = [
            b'MZ',  # Windows executable
            b'\x7fELF',  # Linux executable
            b'#!',  # Script shebang
            b'<?php',  # PHP script
            b'<%',  # ASP script
        ]
        
        for signature in malware_signatures:
            if signature in data[:100]:  # Check first 100 bytes
                threats.append(f"Potential malware signature: {signature}")
        
        # Check for suspicious strings
        suspicious_strings = [b'eval(', b'exec(', b'system(', b'popen(', b'subprocess']
        for string in suspicious_strings:
            if string in data:
                threats.append(f"Suspicious string found: {string}")
        
        return len(threats) == 0, threats
    
    def validate_upload(self, file_data: bytes, filename: str, declared_mime_type: Optional[str] = None) -> FileUploadResult:
        """Validate file upload comprehensively."""
        result = FileUploadResult(
            is_safe=False,
            file_type=None,
            threats_detected=[],
            file_hash="",
            file_size=len(file_data),
            mime_type=declared_mime_type or "unknown"
        )
        
        # Calculate hash
        result.file_hash = self._calculate_hash(file_data)
        
        # Validate filename
        filename_safe, filename_threats = self._validate_filename(filename)
        result.threats_detected.extend(filename_threats)
        
        # Detect file type by magic number
        detected_mime = self._detect_file_type_by_magic(file_data)
        
        # Detect file type by extension
        ext_mime = self._detect_file_type_by_extension(filename)
        
        # Use declared MIME if provided, otherwise use detected
        if declared_mime_type:
            result.mime_type = declared_mime_type
        elif detected_mime:
            result.mime_type = detected_mime
        elif ext_mime:
            result.mime_type = ext_mime
        
        # Validate MIME type
        mime_safe, mime_error = self._validate_mime_type(result.mime_type)
        if not mime_safe:
            result.threats_detected.append(mime_error)
            result.error = mime_error
            return result
        
        # Validate file size
        size_safe, size_error = self._validate_file_size(len(file_data), result.mime_type)
        if not size_safe:
            result.threats_detected.append(size_error)
            result.error = size_error
            return result
        
        # Validate file content
        content_safe, content_threats = self._validate_file_content(file_data, result.mime_type)
        result.threats_detected.extend(content_threats)
        
        # Scan for malware
        malware_safe, malware_threats = self.scan_for_malware(file_data)
        result.threats_detected.extend(malware_threats)
        
        # Determine file type enum
        for ft in FileType:
            if ft.value == result.mime_type:
                result.file_type = ft
                break
        
        # Final safety check
        result.is_safe = (
            filename_safe and
            mime_safe and
            size_safe and
            content_safe and
            malware_safe and
            len(result.threats_detected) == 0
        )
        
        if not result.is_safe and not result.error:
            result.error = f"File rejected: {len(result.threats_detected)} threats detected"
        
        return result


# Global security instance
_file_upload_security = FileUploadSecurity()


def get_file_upload_security() -> FileUploadSecurity:
    """Get the global file upload security instance."""
    return _file_upload_security


def validate_file_upload(file_data: bytes, filename: str, declared_mime_type: Optional[str] = None) -> FileUploadResult:
    """Validate file upload."""
    return _file_upload_security.validate_upload(file_data, filename, declared_mime_type)
