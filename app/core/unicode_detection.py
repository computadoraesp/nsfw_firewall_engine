"""Unicode homoglyph detection and normalization for NSFW evasion prevention.

Detects and normalizes characters from different alphabets that visually resemble
ASCII characters to prevent evasion attacks using Cyrillic, Greek, or other
scripts.
"""

from __future__ import annotations

import logging
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

logger = logging.getLogger("nsfw_engine.core.unicode_detection")


# Common homoglyph mappings: Unicode -> ASCII equivalent
# Based on confusable characters that visually resemble ASCII
HOMOGLYPH_MAP: Dict[str, str] = {
    # Cyrillic homoglyphs
    'а': 'a', 'А': 'A',  # Cyrillic a -> Latin a/A
    'е': 'e', 'Е': 'E',  # Cyrillic ie -> Latin e/E
    'ё': 'e', 'Ё': 'E',  # Cyrillic io -> Latin e/E
    'о': 'o', 'О': 'O',  # Cyrillic o -> Latin o/O
    'р': 'p', 'Р': 'P',  # Cyrillic er -> Latin p/P
    'с': 'c', 'С': 'C',  # Cyrillic es -> Latin c/C
    'у': 'y', 'У': 'Y',  # Cyrillic u -> Latin y/Y
    'х': 'x', 'Х': 'X',  # Cyrillic kha -> Latin x/X
    'і': 'i', 'І': 'I',  # Cyrillic Ukrainian i -> Latin i/I
    'ј': 'j', 'Ј': 'J',  # Cyrillic je -> Latin j/J
    'к': 'k', 'К': 'K',  # Cyrillic ka -> Latin k/K
    'м': 'm', 'М': 'M',  # Cyrillic em -> Latin m/M
    'н': 'h', 'Н': 'H',  # Cyrillic en -> Latin h/H
    'т': 't', 'Т': 'T',  # Cyrillic te -> Latin t/T
    'в': 'b', 'В': 'B',  # Cyrillic ve -> Latin b/B
    'г': 'r', 'Г': 'R',  # Cyrillic ge -> Latin r/R
    'д': 'd', 'Д': 'D',  # Cyrillic de -> Latin d/D
    'з': '3', 'З': '3',  # Cyrillic ze -> Latin 3
    'п': 'n', 'П': 'N',  # Cyrillic pe -> Latin n/N
    'ь': 'b', 'Ь': 'B',  # Cyrillic soft sign -> Latin b/B
    'ъ': 'b', 'Ъ': 'B',  # Cyrillic hard sign -> Latin b/B
    'э': 'e', 'Э': 'E',  # Cyrillic e -> Latin e/E
    'ф': 'o', 'Ф': 'O',  # Cyrillic ef -> Latin o/O
    'ѕ': 's', 'Ѕ': 'S',  # Macedonian dze -> Latin s/S
    'є': 'e', 'Є': 'E',  # Ukrainian ie -> Latin e/E
    'ї': 'i', 'Ї': 'I',  # Ukrainian yi -> Latin i/I
    'ґ': 'r', 'Ґ': 'R',  # Ukrainian ghe -> Latin r/R
    
    # Greek homoglyphs
    'α': 'a', 'Α': 'A',  # Greek alpha -> Latin a/A
    'β': 'b', 'Β': 'B',  # Greek beta -> Latin b/B
    'γ': 'y', 'Γ': 'Y',  # Greek gamma -> Latin y/Y
    'δ': 'd', 'Δ': 'D',  # Greek delta -> Latin d/D
    'ε': 'e', 'Ε': 'E',  # Greek epsilon -> Latin e/E
    'ζ': 'z', 'Ζ': 'Z',  # Greek zeta -> Latin z/Z
    'η': 'n', 'Η': 'N',  # Greek eta -> Latin n/N
    'θ': 'o', 'Θ': 'O',  # Greek theta -> Latin o/O
    'ι': 'i', 'Ι': 'I',  # Greek iota -> Latin i/I
    'κ': 'k', 'Κ': 'K',  # Greek kappa -> Latin k/K
    'λ': 'l', 'Λ': 'L',  # Greek lambda -> Latin l/L
    'μ': 'm', 'Μ': 'M',  # Greek mu -> Latin m/M
    'ν': 'v', 'Ν': 'N',  # Greek nu -> Latin v/N
    'ξ': 'x', 'Ξ': 'X',  # Greek xi -> Latin x/X
    'ο': 'o', 'Ο': 'O',  # Greek omicron -> Latin o/O
    'π': 'n', 'Π': 'N',  # Greek pi -> Latin n/N
    'ρ': 'p', 'Ρ': 'P',  # Greek rho -> Latin p/P
    'σ': 's', 'Σ': 'S',  # Greek sigma -> Latin s/S
    'τ': 't', 'Τ': 'T',  # Greek tau -> Latin t/T
    'υ': 'u', 'Υ': 'Y',  # Greek upsilon -> Latin u/Y
    'φ': 'o', 'Φ': 'O',  # Greek phi -> Latin o/O
    'χ': 'x', 'Χ': 'X',  # Greek chi -> Latin x/X
    'ψ': 'w', 'Ψ': 'W',  # Greek psi -> Latin w/W
    'ω': 'w', 'Ω': 'W',  # Greek omega -> Latin w/W
    
    # Other common confusables
    'ı': 'i', 'İ': 'I',  # Turkish dotless i
    'ſ': 's',  # Latin long s
    '℮': 'e',  # Estimated sign
    '№': 'No',  # Numero sign
    '™': 'TM',  # Trademark
    '®': 'R',  # Registered
    '©': 'C',  # Copyright
}


@dataclass
class UnicodeAnalysisResult:
    """Result of Unicode analysis."""
    
    has_non_ascii: bool = False
    non_ascii_count: int = 0
    non_ascii_chars: Set[str] = field(default_factory=set)
    homoglyph_count: int = 0
    homoglyph_chars: Dict[str, str] = field(default_factory=dict)
    mixed_scripts: bool = False
    scripts_detected: Set[str] = field(default_factory=set)
    normalized_text: str = ""
    suspicious_score: float = 0.0


def get_unicode_script(char: str) -> str:
    """Get the Unicode script name for a character."""
    try:
        name = unicodedata.name(char, '')
        if not name:
            return "Unknown"
        # Extract script from Unicode name (e.g., "CYRILLIC SMALL LETTER A" -> "CYRILLIC")
        parts = name.split()
        if len(parts) >= 2:
            return parts[0]
        return parts[0] if parts else "Unknown"
    except Exception:
        return "Unknown"


def is_ascii(char: str) -> bool:
    """Check if character is ASCII."""
    return ord(char) < 128


def is_homoglyph(char: str) -> bool:
    """Check if character is a known homoglyph."""
    return char in HOMOGLYPH_MAP


def normalize_homoglyphs(text: str) -> str:
    """Normalize homoglyphs to ASCII equivalents."""
    result = []
    for char in text:
        if char in HOMOGLYPH_MAP:
            result.append(HOMOGLYPH_MAP[char])
        else:
            result.append(char)
    return ''.join(result)


def analyze_unicode(text: str) -> UnicodeAnalysisResult:
    """Analyze text for Unicode homoglyphs and non-ASCII characters."""
    result = UnicodeAnalysisResult()
    
    if not text:
        return result
    
    scripts = set()
    
    for char in text:
        if not is_ascii(char):
            result.has_non_ascii = True
            result.non_ascii_count += 1
            result.non_ascii_chars.add(char)
            
            script = get_unicode_script(char)
            scripts.add(script)
            
            if is_homoglyph(char):
                result.homoglyph_count += 1
                result.homoglyph_chars[char] = HOMOGLYPH_MAP[char]
    
    result.scripts_detected = scripts
    
    # Check for mixed scripts (suspicious)
    if len(scripts) > 1 and "LATIN" in scripts:
        result.mixed_scripts = True
    
    # Normalize text
    result.normalized_text = normalize_homoglyphs(text)
    
    # Calculate suspicious score
    # High score for: many homoglyphs, mixed scripts, high non-ASCII ratio
    if result.homoglyph_count > 0:
        result.suspicious_score += min(0.5, result.homoglyph_count * 0.1)
    
    if result.mixed_scripts:
        result.suspicious_score += 0.3
    
    if result.non_ascii_count > len(text) * 0.1:  # >10% non-ASCII
        result.suspicious_score += 0.2
    
    result.suspicious_score = min(1.0, result.suspicious_score)
    
    return result


def contains_homoglyph_evasion(text: str, keywords: List[str]) -> Tuple[bool, List[str]]:
    """Check if text contains homoglyph evasion of keywords.
    
    Returns (has_evasion, list_of_evasion_attempts).
    """
    if not text or not keywords:
        return False, []
    
    # Normalize text
    normalized = normalize_homoglyphs(text.lower())
    original_lower = text.lower()
    
    evasion_attempts = []
    
    for keyword in keywords:
        keyword_lower = keyword.lower()
        
        # Check if keyword appears in original (no evasion)
        if keyword_lower in original_lower:
            continue
        
        # Check if keyword appears in normalized (evasion detected)
        if keyword_lower in normalized:
            evasion_attempts.append(keyword)
    
    return len(evasion_attempts) > 0, evasion_attempts


__all__ = [
    "UnicodeAnalysisResult",
    "analyze_unicode",
    "normalize_homoglyphs",
    "contains_homoglyph_evasion",
    "is_homoglyph",
    "get_unicode_script",
]
