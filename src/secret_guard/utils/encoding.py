"""Encoding detection utilities for file handling."""

import chardet


class EncodingError(Exception):
    """Exception raised when encoding cannot be detected."""
    pass


def detect_encoding(filepath: str, sample_size: int = 8192) -> str:
    """
    Detect file encoding, returns 'utf-8' or detected encoding.

    Args:
        filepath: Path to the file to detect encoding for
        sample_size: Number of bytes to read for detection

    Returns:
        Detected encoding string (e.g., 'utf-8', 'ascii', 'iso-8859-1')

    Raises:
        EncodingError: If encoding cannot be reliably detected
    """
    # Try UTF-8 first (fast path)
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            f.read(sample_size)
        return 'utf-8'
    except UnicodeDecodeError:
        pass

    # Fall back to chardet for detection
    try:
        with open(filepath, 'rb') as f:
            raw_data = f.read(sample_size)

        result = chardet.detect(raw_data)

        if result['encoding'] is None or result['confidence'] < 0.7:
            raise EncodingError(
                f"Could not reliably detect encoding for {filepath}. "
                f"Detection result: {result}"
            )

        return result['encoding']

    except Exception as e:
        raise EncodingError(f"Error detecting encoding for {filepath}: {e}")
