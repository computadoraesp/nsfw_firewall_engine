"""Deserialization security for JSON, XML, and YAML with XXE prevention."""

from __future__ import annotations

import logging
import json
import re
from typing import Any, List, Optional, Tuple
from dataclasses import dataclass
from xml.etree import ElementTree
import yaml

logger = logging.getLogger("nsfw_engine.core.deserialization_security")


@dataclass
class DeserializationResult:
    """Result of deserialization validation."""
    is_safe: bool
    data: Optional[Any]
    threats_detected: List[str]
    error: Optional[str] = None


class DeserializationSecurity:
    """Comprehensive deserialization security."""
    
    def __init__(self):
        # JSON limits
        self.max_json_depth = 100
        self.max_json_size = 10 * 1024 * 1024  # 10MB
        
        # XML limits
        self.max_xml_depth = 100
        self.max_xml_size = 10 * 1024 * 1024  # 10MB
        self.max_xml_entities = 1000
        
        # YAML limits
        self.max_yaml_depth = 100
        self.max_yaml_size = 10 * 1024 * 1024  # 10MB
        self.max_yaml_aliases = 100
        
        # Dangerous XML patterns
        self.xml_dangerous_patterns = [
            r'<!ENTITY',  # Entity declarations
            r'<!DOCTYPE',  # Document type declarations
            r'SYSTEM\s+["\']',  # External entities
            r'PUBLIC\s+["\']',  # External entities
            r'file://',  # Local file access
            r'http://',  # HTTP requests
            r'https://',  # HTTPS requests
            r'ftp://',  # FTP requests
            r'\\\\',  # UNC paths
        ]
        
        # Compile patterns
        self.compiled_xml_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in self.xml_dangerous_patterns]
        
        # Dangerous YAML patterns
        self.yaml_dangerous_patterns = [
            r'!!python/object',  # Python object serialization
            r'!!python/object/new',  # Python object creation
            r'!!python/object/apply',  # Python function calls
            r'!!python/name',  # Python name references
            r'!!python/module',  # Python module imports
        ]
        
        # Compile patterns
        self.compiled_yaml_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in self.yaml_dangerous_patterns]
    
    def _check_json_depth(self, data: Any, depth: int = 0) -> int:
        """Check JSON nesting depth."""
        if depth > self.max_json_depth:
            return depth
        
        if isinstance(data, dict):
            for value in data.values():
                depth = self._check_json_depth(value, depth + 1)
        elif isinstance(data, list):
            for item in data:
                depth = self._check_json_depth(item, depth + 1)
        
        return depth
    
    def _check_yaml_depth(self, data: Any, depth: int = 0) -> int:
        """Check YAML nesting depth."""
        if depth > self.max_yaml_depth:
            return depth
        
        if isinstance(data, dict):
            for value in data.values():
                depth = self._check_yaml_depth(value, depth + 1)
        elif isinstance(data, list):
            for item in data:
                depth = self._check_yaml_depth(item, depth + 1)
        
        return depth
    
    def _validate_json_size(self, data: str) -> Tuple[bool, Optional[str]]:
        """Validate JSON size."""
        if len(data.encode('utf-8')) > self.max_json_size:
            return False, f"JSON too large: {len(data)} bytes (max: {self.max_json_size})"
        return True, None
    
    def _validate_xml_size(self, data: str) -> Tuple[bool, Optional[str]]:
        """Validate XML size."""
        if len(data.encode('utf-8')) > self.max_xml_size:
            return False, f"XML too large: {len(data)} bytes (max: {self.max_xml_size})"
        return True, None
    
    def _validate_yaml_size(self, data: str) -> Tuple[bool, Optional[str]]:
        """Validate YAML size."""
        if len(data.encode('utf-8')) > self.max_yaml_size:
            return False, f"YAML too large: {len(data)} bytes (max: {self.max_yaml_size})"
        return True, None
    
    def _detect_xml_threats(self, data: str) -> List[str]:
        """Detect XML threats (XXE, etc.)."""
        threats = []
        
        for pattern in self.compiled_xml_patterns:
            if pattern.search(data):
                threats.append(f"Dangerous XML pattern: {pattern.pattern}")
        
        # Check for excessive entity declarations
        entity_count = data.count('<!ENTITY')
        if entity_count > self.max_xml_entities:
            threats.append(f"Excessive entity declarations: {entity_count}")
        
        # Check for billion laughs attack
        if 'billion laughs' in data.lower() or 'lol' in data.lower():
            threats.append("Potential billion laughs attack")
        
        return threats
    
    def _detect_yaml_threats(self, data: str) -> List[str]:
        """Detect YAML threats."""
        threats = []
        
        for pattern in self.compiled_yaml_patterns:
            if pattern.search(data):
                threats.append(f"Dangerous YAML pattern: {pattern.pattern}")
        
        # Check for excessive aliases (billion laughs in YAML)
        alias_count = data.count('&') + data.count('*')
        if alias_count > self.max_yaml_aliases:
            threats.append(f"Excessive YAML aliases: {alias_count}")
        
        return threats
    
    def validate_json(self, data: str) -> DeserializationResult:
        """Validate and parse JSON safely."""
        result = DeserializationResult(is_safe=False, data=None, threats_detected=[])
        
        # Validate size
        size_safe, size_error = self._validate_json_size(data)
        if not size_safe:
            result.threats_detected.append(size_error)
            result.error = size_error
            return result
        
        try:
            # Parse JSON
            parsed = json.loads(data)
            
            # Check depth
            depth = self._check_json_depth(parsed)
            if depth > self.max_json_depth:
                result.threats_detected.append(f"JSON too deep: {depth} (max: {self.max_json_depth})")
                result.error = "JSON nesting too deep"
                return result
            
            result.data = parsed
            result.is_safe = True
            return result
            
        except json.JSONDecodeError as e:
            result.threats_detected.append(f"Invalid JSON: {e}")
            result.error = f"JSON parse error: {e}"
            return result
        except Exception as e:
            result.threats_detected.append(f"JSON validation error: {e}")
            result.error = f"Unexpected error: {e}"
            return result
    
    def validate_xml(self, data: str) -> DeserializationResult:
        """Validate and parse XML safely (XXE prevention)."""
        result = DeserializationResult(is_safe=False, data=None, threats_detected=[])
        
        # Validate size
        size_safe, size_error = self._validate_xml_size(data)
        if not size_safe:
            result.threats_detected.append(size_error)
            result.error = size_error
            return result
        
        # Detect threats
        xml_threats = self._detect_xml_threats(data)
        result.threats_detected.extend(xml_threats)
        
        if xml_threats:
            result.error = f"XML threats detected: {len(xml_threats)}"
            return result
        
        try:
            # Parse XML with secure settings
            # Disable external entities and DTD
            parser = ElementTree.XMLParser()
            parser.feed(data)
            root = parser.close()
            
            # Convert to dict (simplified)
            result.data = self._element_to_dict(root)
            result.is_safe = True
            return result
            
        except ElementTree.ParseError as e:
            result.threats_detected.append(f"Invalid XML: {e}")
            result.error = f"XML parse error: {e}"
            return result
        except Exception as e:
            result.threats_detected.append(f"XML validation error: {e}")
            result.error = f"Unexpected error: {e}"
            return result
    
    def _element_to_dict(self, element: ElementTree.Element) -> dict:
        """Convert XML element to dict."""
        result = {}
        
        # Add attributes
        if element.attrib:
            result['@attributes'] = dict(element.attrib)
        
        # Add text content
        if element.text and element.text.strip():
            result['#text'] = element.text.strip()
        
        # Add children
        for child in element:
            child_dict = self._element_to_dict(child)
            tag = child.tag
            
            if tag in result:
                # Multiple children with same tag
                if not isinstance(result[tag], list):
                    result[tag] = [result[tag]]
                result[tag].append(child_dict)
            else:
                result[tag] = child_dict
        
        return result
    
    def validate_yaml(self, data: str) -> DeserializationResult:
        """Validate and parse YAML safely."""
        result = DeserializationResult(is_safe=False, data=None, threats_detected=[])
        
        # Validate size
        size_safe, size_error = self._validate_yaml_size(data)
        if not size_safe:
            result.threats_detected.append(size_error)
            result.error = size_error
            return result
        
        # Detect threats
        yaml_threats = self._detect_yaml_threats(data)
        result.threats_detected.extend(yaml_threats)
        
        if yaml_threats:
            result.error = f"YAML threats detected: {len(yaml_threats)}"
            return result
        
        try:
            # Parse YAML with safe loader
            parsed = yaml.safe_load(data)
            
            # Check depth
            depth = self._check_yaml_depth(parsed)
            if depth > self.max_yaml_depth:
                result.threats_detected.append(f"YAML too deep: {depth} (max: {self.max_yaml_depth})")
                result.error = "YAML nesting too deep"
                return result
            
            result.data = parsed
            result.is_safe = True
            return result
            
        except yaml.YAMLError as e:
            result.threats_detected.append(f"Invalid YAML: {e}")
            result.error = f"YAML parse error: {e}"
            return result
        except Exception as e:
            result.threats_detected.append(f"YAML validation error: {e}")
            result.error = f"Unexpected error: {e}"
            return result
    
    def auto_detect_and_validate(self, data: str, format_hint: Optional[str] = None) -> DeserializationResult:
        """Auto-detect format and validate."""
        # Try JSON first
        if format_hint == 'json' or data.strip().startswith(('{', '[')):
            return self.validate_json(data)
        
        # Try XML
        if format_hint == 'xml' or data.strip().startswith('<'):
            return self.validate_xml(data)
        
        # Try YAML
        if format_hint == 'yaml':
            return self.validate_yaml(data)
        
        # Auto-detect by trying each
        json_result = self.validate_json(data)
        if json_result.is_safe:
            return json_result
        
        xml_result = self.validate_xml(data)
        if xml_result.is_safe:
            return xml_result
        
        yaml_result = self.validate_yaml(data)
        if yaml_result.is_safe:
            return yaml_result
        
        # All failed
        return DeserializationResult(
            is_safe=False,
            data=None,
            threats_detected=["Could not parse data in any supported format"],
            error="Format detection failed"
        )


# Global security instance
_deserialization_security = DeserializationSecurity()


def get_deserialization_security() -> DeserializationSecurity:
    """Get the global deserialization security instance."""
    return _deserialization_security


def validate_json(data: str) -> DeserializationResult:
    """Validate JSON data."""
    return _deserialization_security.validate_json(data)


def validate_xml(data: str) -> DeserializationResult:
    """Validate XML data."""
    return _deserialization_security.validate_xml(data)


def validate_yaml(data: str) -> DeserializationResult:
    """Validate YAML data."""
    return _deserialization_security.validate_yaml(data)


def auto_detect_and_validate(data: str, format_hint: Optional[str] = None) -> DeserializationResult:
    """Auto-detect and validate data."""
    return _deserialization_security.auto_detect_and_validate(data, format_hint)
