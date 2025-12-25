"""Entropy calculation for detecting high-entropy strings (e.g., secrets)."""

import math
from typing import List, Tuple
import re


def calculate_entropy(text: str) -> float:
    """
    Calculate Shannon entropy of text.

    Shannon entropy measures the randomness/information content of data.
    Higher entropy suggests more random data (like encoded secrets).

    Args:
        text: Text to calculate entropy for

    Returns:
        Entropy value (bits per character). Typical ranges:
        - English text: ~4.0-4.5
        - Base64 encoded: ~6.0
        - Hex encoded: ~4.0
        - Random strings: ~6.5+
    """
    if not text:
        return 0.0

    # Count frequency of each character
    frequencies = {}
    for char in text:
        frequencies[char] = frequencies.get(char, 0) + 1

    # Calculate entropy using Shannon formula
    entropy = 0.0
    text_len = len(text)

    for count in frequencies.values():
        probability = count / text_len
        entropy -= probability * math.log2(probability)

    return entropy


def is_high_entropy(text: str, threshold: float = 4.5) -> bool:
    """
    Check if text exceeds entropy threshold.

    Args:
        text: Text to check
        threshold: Entropy threshold (default: 4.5)

    Returns:
        True if entropy exceeds threshold
    """
    return calculate_entropy(text) >= threshold


def calculate_base64_entropy(text: str) -> float:
    """
    Calculate entropy specifically for base64-like strings.

    Base64 has a character set of 64 characters (A-Za-z0-9+/=).
    Theoretical maximum entropy is log2(64) ≈ 6.0 bits/char.

    Args:
        text: Text to calculate base64 entropy for

    Returns:
        Entropy value adjusted for base64 character set
    """
    # Only consider base64 characters
    base64_chars = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
    filtered = ''.join(c for c in text if c in base64_chars)

    if not filtered:
        return 0.0

    return calculate_entropy(filtered)


def find_high_entropy_strings(
    text: str,
    threshold: float = 4.5,
    min_length: int = 16,
    max_length: int = 1024
) -> List[Tuple[str, int, int]]:
    """
    Find high-entropy substrings in text.

    Useful for detecting unmatched secrets that weren't caught by patterns.

    Args:
        text: Text to search
        threshold: Entropy threshold
        min_length: Minimum string length to consider
        max_length: Maximum string length to consider

    Returns:
        List of tuples (matched_string, start_pos, end_pos)
    """
    results = []

    # Find sequences of alphanumeric characters (potential secrets)
    # This regex matches continuous alphanumeric sequences
    pattern = re.compile(r'[A-Za-z0-9+/=_-]+')

    for match in pattern.finditer(text):
        matched_text = match.group()

        # Skip if too short or too long
        if len(matched_text) < min_length or len(matched_text) > max_length:
            continue

        # Check entropy
        if is_high_entropy(matched_text, threshold):
            results.append((matched_text, match.start(), match.end()))

    return results


def is_likely_base64(text: str, min_length: int = 16) -> bool:
    """
    Check if text is likely base64 encoded.

    Args:
        text: Text to check
        min_length: Minimum length to consider

    Returns:
        True if text appears to be base64
    """
    if len(text) < min_length:
        return False

    # Check character set
    base64_chars = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
    if not all(c in base64_chars for c in text):
        return False

    # Check length (base64 is multiple of 4, possibly with padding)
    if len(text) % 4 != 0:
        return False

    # Check entropy (base64 should have high entropy)
    return calculate_base64_entropy(text) >= 5.5


def is_likely_hex(text: str, min_length: int = 16) -> bool:
    """
    Check if text is likely hex encoded.

    Args:
        text: Text to check
        min_length: Minimum length to consider

    Returns:
        True if text appears to be hex
    """
    if len(text) < min_length:
        return False

    # Check character set (hex uses 0-9, a-f, A-F)
    hex_pattern = re.compile(r'^[0-9a-fA-F]+$')
    if not hex_pattern.match(text):
        return False

    # Hex strings are often even length
    if len(text) % 2 != 0:
        return False

    # Check entropy (hex should have moderate-high entropy)
    return calculate_entropy(text) >= 3.5
