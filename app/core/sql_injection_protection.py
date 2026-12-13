"""SQL injection protection with query validation and parameterized queries."""

from __future__ import annotations

import logging
import re
from typing import Any, Optional, List, Tuple, Dict
from dataclasses import dataclass

logger = logging.getLogger("nsfw_engine.core.sql_injection_protection")


@dataclass
class SQLInjectionResult:
    """Result of SQL injection validation."""
    is_safe: bool
    threats_detected: List[str]
    sanitized_input: Optional[Any] = None
    error: Optional[str] = None


class SQLInjectionProtector:
    """Protects against SQL injection attacks."""
    
    def __init__(self):
        # SQL injection patterns
        self.sql_injection_patterns = [
            r"(\%27)|(\')|(\-\-)|(\%23)|(#)",  # Quote and comment
            r"((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%23)|(#))",  # = with quote
            r"\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))",  # OR with quotes
            r"((\%27)|(\'))union",  # UNION with quote
            r"exec(\s|\+)+(s|x)p\w+",  # EXEC sp_
            r"UNION(\s|\+)+SELECT",  # UNION SELECT
            r"INSERT(\s|\+)+INTO",  # INSERT INTO
            r"DELETE(\s|\+)+FROM",  # DELETE FROM
            r"DROP(\s|\+)+TABLE",  # DROP TABLE
            r"CREATE(\s|\+)+TABLE",  # CREATE TABLE
            r"ALTER(\s|\+)+TABLE",  # ALTER TABLE
            r"TRUNCATE(\s|\+)+TABLE",  # TRUNCATE TABLE
            r"xp_cmdshell",  # xp_cmdshell
            r"sp_executesql",  # sp_executesql
            r"openrowset",  # openrowset
            r"bulk\s+insert",  # BULK INSERT
        ]
        
        # Compile patterns
        self.compiled_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in self.sql_injection_patterns]
        
        # Dangerous SQL keywords
        self.dangerous_keywords = [
            'UNION', 'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP',
            'CREATE', 'ALTER', 'TRUNCATE', 'EXEC', 'EXECUTE', 'DECLARE',
            'IF', 'ELSE', 'WHILE', 'FOR', 'BEGIN', 'END', 'CASE',
            'OR', 'AND', 'NOT', 'NULL', 'LIKE', 'IN', 'EXISTS',
            'BETWEEN', 'IS', 'AS', 'ON', 'JOIN', 'INNER', 'LEFT',
            'RIGHT', 'FULL', 'OUTER', 'CROSS', 'NATURAL'
        ]
        
        # Safe characters for SQL input
        self.safe_chars = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_ -@.$")
        
        # Input length limits
        self.max_input_length = 10000
        self.max_query_length = 100000
    
    def _detect_sql_injection_patterns(self, input_str: str) -> List[str]:
        """Detect SQL injection patterns."""
        threats = []
        
        for i, pattern in enumerate(self.compiled_patterns):
            if pattern.search(input_str):
                threats.append(f"SQL injection pattern {i}: {self.sql_injection_patterns[i]}")
        
        return threats
    
    def _detect_dangerous_keywords(self, input_str: str) -> List[str]:
        """Detect dangerous SQL keywords."""
        threats = []
        input_upper = input_str.upper()
        
        for keyword in self.dangerous_keywords:
            # Check for keyword with word boundaries
            pattern = rf'\b{keyword}\b'
            if re.search(pattern, input_upper):
                threats.append(f"Dangerous SQL keyword: {keyword}")
        
        return threats
    
    def _validate_input_length(self, input_str: str) -> Tuple[bool, Optional[str]]:
        """Validate input length."""
        if len(input_str) > self.max_input_length:
            return False, f"Input too long: {len(input_str)} (max: {self.max_input_length})"
        return True, None
    
    def _validate_input_characters(self, input_str: str) -> Tuple[bool, List[str]]:
        """Validate input characters."""
        threats = []
        
        for char in input_str:
            if char not in self.safe_chars:
                threats.append(f"Unsafe character: {repr(char)}")
        
        return len(threats) == 0, threats
    
    def _sanitize_string_input(self, input_str: str) -> str:
        """Sanitize string input."""
        # Remove dangerous characters
        sanitized = ""
        for char in input_str:
            if char in self.safe_chars:
                sanitized += char
            else:
                # Replace with underscore
                sanitized += '_'
        
        # Limit length
        if len(sanitized) > self.max_input_length:
            sanitized = sanitized[:self.max_input_length]
        
        return sanitized
    
    def _sanitize_numeric_input(self, input_str: str) -> Optional[float]:
        """Sanitize numeric input."""
        try:
            # Remove any non-numeric characters except decimal point and minus
            cleaned = re.sub(r'[^0-9.\-]', '', input_str)
            return float(cleaned)
        except Exception:
            return None
    
    def _sanitize_boolean_input(self, input_str: str) -> Optional[bool]:
        """Sanitize boolean input."""
        input_lower = input_str.lower().strip()
        if input_lower in ('true', '1', 'yes', 'on'):
            return True
        elif input_lower in ('false', '0', 'no', 'off'):
            return False
        return None
    
    def validate_input(self, input_data: Any, input_type: str = "string") -> SQLInjectionResult:
        """Validate input for SQL injection."""
        result = SQLInjectionResult(is_safe=False, threats_detected=[])
        
        # Convert to string for analysis
        input_str = str(input_data)
        
        # Validate length
        length_safe, length_error = self._validate_input_length(input_str)
        if not length_safe:
            result.threats_detected.append(length_error)
            result.error = length_error
            return result
        
        # Detect SQL injection patterns
        injection_threats = self._detect_sql_injection_patterns(input_str)
        result.threats_detected.extend(injection_threats)
        
        # Detect dangerous keywords
        keyword_threats = self._detect_dangerous_keywords(input_str)
        result.threats_detected.extend(keyword_threats)
        
        # Validate characters
        char_safe, char_threats = self._validate_input_characters(input_str)
        result.threats_detected.extend(char_threats)
        
        # Sanitize based on type
        if input_type == "string":
            result.sanitized_input = self._sanitize_string_input(input_str)
        elif input_type == "numeric":
            result.sanitized_input = self._sanitize_numeric_input(input_str)
        elif input_type == "boolean":
            result.sanitized_input = self._sanitize_boolean_input(input_str)
        else:
            result.sanitized_input = self._sanitize_string_input(input_str)
        
        # Final safety check
        result.is_safe = len(result.threats_detected) == 0
        
        if not result.is_safe:
            result.error = f"Input rejected: {len(result.threats_detected)} threats detected"
        
        return result
    
    def validate_query(self, query: str) -> SQLInjectionResult:
        """Validate SQL query for injection."""
        result = SQLInjectionResult(is_safe=False, threats_detected=[])
        
        # Validate query length
        if len(query) > self.max_query_length:
            result.threats_detected.append(f"Query too long: {len(query)} (max: {self.max_query_length})")
            result.error = "Query too long"
            return result
        
        # Check for multiple statements
        if ';' in query:
            result.threats_detected.append("Multiple statements detected")
        
        # Check for dangerous patterns
        injection_threats = self._detect_sql_injection_patterns(query)
        result.threats_detected.extend(injection_threats)
        
        # Check for dangerous keywords in suspicious context
        # Allow keywords in proper SQL context, but flag suspicious usage
        keyword_threats = self._detect_dangerous_keywords(query)
        # Only flag if combined with injection patterns
        if injection_threats and keyword_threats:
            result.threats_detected.extend(keyword_threats)
        
        result.is_safe = len(result.threats_detected) == 0
        
        if not result.is_safe:
            result.error = f"Query rejected: {len(result.threats_detected)} threats detected"
        
        return result
    
    def create_parameterized_query(self, template: str, params: Dict[str, Any]) -> Tuple[str, List[Any]]:
        """Create parameterized query safely."""
        # This is a helper to ensure parameterized queries are used
        # In practice, use your ORM's parameterized query methods
        
        # Validate template
        query_result = self.validate_query(template)
        if not query_result.is_safe:
            raise ValueError(f"Unsafe query template: {query_result.error}")
        
        # Validate each parameter
        sanitized_params = []
        for param_name, param_value in params.items():
            # Determine type based on value
            if isinstance(param_value, (int, float)):
                input_type = "numeric"
            elif isinstance(param_value, bool):
                input_type = "boolean"
            else:
                input_type = "string"
            
            validation = self.validate_input(param_value, input_type)
            if not validation.is_safe:
                raise ValueError(f"Unsafe parameter {param_name}: {validation.error}")
            
            sanitized_params.append(validation.sanitized_input)
        
        return template, sanitized_params
    
    def log_suspicious_query(self, query: str, params: Any, client_ip: str):
        """Log suspicious query attempt."""
        logger.warning(
            f"Suspicious SQL query detected from {client_ip}: "
            f"query={query[:100]}..., params={str(params)[:100]}..."
        )


# Global protector instance
_sql_injection_protector = SQLInjectionProtector()


def get_sql_injection_protector() -> SQLInjectionProtector:
    """Get the global SQL injection protector."""
    return _sql_injection_protector


def validate_sql_input(input_data: Any, input_type: str = "string") -> SQLInjectionResult:
    """Validate input for SQL injection."""
    return _sql_injection_protector.validate_input(input_data, input_type)


def validate_sql_query(query: str) -> SQLInjectionResult:
    """Validate SQL query."""
    return _sql_injection_protector.validate_query(query)


def create_parameterized_query(template: str, params: Dict[str, Any]) -> Tuple[str, List[Any]]:
    """Create parameterized query."""
    return _sql_injection_protector.create_parameterized_query(template, params)
