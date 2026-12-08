"""RCE (Remote Code Execution) protection with command injection and deserialization defense."""

from __future__ import annotations

import logging
import re
import subprocess
import pickle
import json
import base64
from typing import Any, Optional, List, Tuple
from dataclasses import dataclass

logger = logging.getLogger("nsfw_engine.core.rce_protection")


@dataclass
class RCEAnalysisResult:
    """Result of RCE analysis."""
    is_safe: bool
    threats_detected: List[str]
    risk_score: float


class RCEProtector:
    """Protects against Remote Code Execution attacks."""
    
    def __init__(self):
        # Command injection patterns
        self.command_injection_patterns = [
            r'[;&|`$]',  # Command separators
            r'\$\(',  # Command substitution
            r'`.*`',  # Backtick execution
            r'\|\s*sh\b',  # Pipe to shell
            r'>\s*/dev/',  # Redirect to device
            r'>\s*/etc/',  # Redirect to etc
            r'rm\s+-rf',  # Destructive commands
            r'curl\s+.*\|',  # Pipe curl output
            r'wget\s+.*\|',  # Pipe wget output
            r'nc\s+-e',  # Netcat with exec
            r'bash\s+-i',  # Interactive bash
            r'/bin/sh',  # Shell execution
            r'/bin/bash',  # Bash execution
            r'python\s+-c',  # Python code execution
            r'perl\s+-e',  # Perl code execution
            r'ruby\s+-e',  # Ruby code execution
            r'php\s+-r',  # PHP code execution
        ]
        
        # Compile patterns
        self.compiled_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in self.command_injection_patterns]
        
        # Safe commands allowlist (if needed)
        self.safe_commands = {
            'ls', 'cat', 'grep', 'find', 'head', 'tail', 'wc', 'sort', 'uniq',
            'echo', 'printf', 'date', 'whoami', 'pwd', 'hostname', 'uname'
        }
        
        # Dangerous pickle modules to block
        self.dangerous_pickle_modules = {
            'os', 'sys', 'subprocess', 'socket', 'urllib', 'requests',
            'eval', 'exec', 'compile', '__import__', 'open', 'file'
        }
    
    def detect_command_injection(self, input_str: str) -> Tuple[bool, List[str]]:
        """Detect command injection attempts."""
        threats = []
        
        for i, pattern in enumerate(self.compiled_patterns):
            if pattern.search(input_str):
                threats.append(f"Command injection pattern {i}: {self.command_injection_patterns[i]}")
        
        # Check for shell metacharacters
        dangerous_chars = [';', '&', '|', '`', '$', '(', ')', '<', '>', '\\']
        for char in dangerous_chars:
            if char in input_str:
                threats.append(f"Dangerous character: {char}")
        
        # Check for path traversal in commands
        if '..' in input_str or '/' in input_str or '\\' in input_str:
            threats.append("Path traversal attempt")
        
        return len(threats) > 0, threats
    
    def validate_command(self, command: str, args: List[str]) -> Tuple[bool, Optional[str]]:
        """Validate command and arguments for safety."""
        # Check command injection in command
        has_injection, threats = self.detect_command_injection(command)
        if has_injection:
            return False, f"Command injection detected: {threats}"
        
        # Check each argument
        for arg in args:
            has_injection, threats = self.detect_command_injection(str(arg))
            if has_injection:
                return False, f"Argument injection detected: {threats}"
        
        # Check if command is in safe list (if strict mode)
        cmd_base = command.split()[0] if command else ''
        if cmd_base and cmd_base not in self.safe_commands:
            # Allow but log warning
            logger.warning(f"Non-standard command used: {cmd_base}")
        
        return True, None
    
    def safe_subprocess_run(self, command: List[str], **kwargs) -> subprocess.CompletedProcess:
        """Safely run subprocess with validation."""
        # Validate command
        if command:
            is_safe, error = self.validate_command(command[0], command[1:] if len(command) > 1 else [])
            if not is_safe:
                raise ValueError(f"Unsafe command blocked: {error}")
        
        # Ensure shell=False
        kwargs['shell'] = False
        
        # Add timeout if not specified
        if 'timeout' not in kwargs:
            kwargs['timeout'] = 30
        
        # Run command
        return subprocess.run(command, **kwargs)
    
    def detect_pickle_threats(self, data: bytes) -> Tuple[bool, List[str]]:
        """Detect malicious pickle payloads."""
        threats = []
        
        try:
            # Try to unpickle to check for malicious objects
            # This is dangerous - only for analysis, never execute
            import pickletools
            
            # Disassemble pickle to check for dangerous operations
            for opcode, arg, pos in pickletools.genops(data):
                if opcode.name in ('GLOBAL', 'STACK_GLOBAL'):
                    # Check if importing dangerous module
                    if arg and isinstance(arg, tuple):
                        module = arg[0] if arg else ''
                        if module in self.dangerous_pickle_modules:
                            threats.append(f"Dangerous pickle import: {module}")
                
                if opcode.name in ('REDUCE', 'BUILD'):
                    # Check for object instantiation
                    threats.append(f"Potentially dangerous pickle opcode: {opcode.name}")
        
        except Exception as e:
            threats.append(f"Pickle analysis error: {e}")
        
        return len(threats) > 0, threats
    
    def safe_pickle_loads(self, data: bytes) -> Any:
        """Safely load pickle data with restrictions."""
        # Check for threats first
        has_threats, threats = self.detect_pickle_threats(data)
        if has_threats:
            raise ValueError(f"Malicious pickle detected: {threats}")
        
        # Use restricted unpickler
        class RestrictedUnpickler(pickle.Unpickler):
            def find_class(self, module, name):
                # Only allow safe modules
                safe_modules = {'builtins', 'collections', 'datetime', 'decimal', 'fractions', 'numbers', 're'}
                if module not in safe_modules:
                    raise pickle.UnpicklingError(f"Forbidden module: {module}")
                return super().find_class(module, name)
        
        return RestrictedUnpickler(io.BytesIO(data)).load()
    
    def analyze_input(self, input_data: Any) -> RCEAnalysisResult:
        """Analyze input for RCE threats."""
        threats = []
        risk_score = 0.0
        
        # Check string inputs
        if isinstance(input_data, str):
            has_injection, injection_threats = self.detect_command_injection(input_data)
            if has_injection:
                threats.extend(injection_threats)
                risk_score += 0.5
        
        # Check bytes inputs (potential pickle)
        elif isinstance(input_data, bytes):
            # Check if looks like pickle
            if input_data.startswith(b'\x80'):
                has_threats, pickle_threats = self.detect_pickle_threats(input_data)
                if has_threats:
                    threats.extend(pickle_threats)
                    risk_score += 0.7
        
        # Check dict/list inputs recursively
        elif isinstance(input_data, (dict, list)):
            items = input_data.values() if isinstance(input_data, dict) else input_data
            for item in items:
                result = self.analyze_input(item)
                if not result.is_safe:
                    threats.extend(result.threats_detected)
                    risk_score = max(risk_score, result.risk_score)
        
        risk_score = min(1.0, risk_score)
        is_safe = len(threats) == 0
        
        return RCEAnalysisResult(
            is_safe=is_safe,
            threats_detected=threats,
            risk_score=risk_score
        )


# Global protector instance
_rce_protector = RCEProtector()


def get_rce_protector() -> RCEProtector:
    """Get the global RCE protector."""
    return _rce_protector


def analyze_rce(input_data: Any) -> RCEAnalysisResult:
    """Analyze input for RCE threats."""
    return _rce_protector.analyze_input(input_data)


def safe_subprocess_run(command: List[str], **kwargs) -> subprocess.CompletedProcess:
    """Safely run subprocess with validation."""
    return _rce_protector.safe_subprocess_run(command, **kwargs)


def safe_pickle_loads(data: bytes) -> Any:
    """Safely load pickle data."""
    return _rce_protector.safe_pickle_loads(data)
