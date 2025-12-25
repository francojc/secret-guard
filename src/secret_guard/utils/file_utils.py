"""File operation utilities for atomic writes and safe file handling."""

import os
import shutil
import uuid
from typing import Optional


def atomic_write(
    filepath: str,
    content: str,
    encoding: str = 'utf-8',
    preserve_permissions: bool = True
) -> None:
    """
    Atomic file write using temporary file and rename.

    Ensures file is never left in a corrupted state. If write fails,
    original file is unchanged.

    Args:
        filepath: Path to file to write
        content: Content to write
        encoding: File encoding (default: utf-8)
        preserve_permissions: Preserve original file permissions

    Raises:
        OSError: If write operation fails
    """
    # Create temp file in same directory (for atomic rename)
    dirpath = os.path.dirname(filepath) or '.'
    temp_path = os.path.join(dirpath, f".tmp.{uuid.uuid4()}.{os.path.basename(filepath)}")

    try:
        # Write to temp file
        with open(temp_path, 'w', encoding=encoding) as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())  # Ensure written to disk

        # Preserve original file permissions
        if preserve_permissions and os.path.exists(filepath):
            shutil.copystat(filepath, temp_path)

        # Atomic rename (replaces existing file)
        os.replace(temp_path, filepath)

    except Exception:
        # Clean up temp file on error
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except Exception:
                pass
        raise


def atomic_write_bytes(
    filepath: str,
    content: bytes,
    preserve_permissions: bool = True
) -> None:
    """
    Atomic file write for binary content.

    Args:
        filepath: Path to file to write
        content: Binary content to write
        preserve_permissions: Preserve original file permissions

    Raises:
        OSError: If write operation fails
    """
    dirpath = os.path.dirname(filepath) or '.'
    temp_path = os.path.join(dirpath, f".tmp.{uuid.uuid4()}.{os.path.basename(filepath)}")

    try:
        # Write to temp file
        with open(temp_path, 'wb') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())

        # Preserve original file permissions
        if preserve_permissions and os.path.exists(filepath):
            shutil.copystat(filepath, temp_path)

        # Atomic rename
        os.replace(temp_path, filepath)

    except Exception:
        # Clean up temp file on error
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except Exception:
                pass
        raise


def safe_read(filepath: str, encoding: Optional[str] = None) -> str:
    """
    Safely read file with encoding detection.

    Args:
        filepath: Path to file to read
        encoding: Optional encoding (if None, will be detected)

    Returns:
        File content as string

    Raises:
        FileNotFoundError: If file doesn't exist
        EncodingError: If encoding cannot be detected
    """
    if encoding is None:
        from secret_guard.utils.encoding import detect_encoding
        encoding = detect_encoding(filepath)

    with open(filepath, 'r', encoding=encoding) as f:
        return f.read()


def safe_read_bytes(filepath: str) -> bytes:
    """
    Safely read file as bytes.

    Args:
        filepath: Path to file to read

    Returns:
        File content as bytes

    Raises:
        FileNotFoundError: If file doesn't exist
    """
    with open(filepath, 'rb') as f:
        return f.read()


def ensure_directory_exists(dirpath: str) -> None:
    """
    Ensure directory exists, creating it if necessary.

    Args:
        dirpath: Path to directory

    Raises:
        OSError: If directory cannot be created
    """
    os.makedirs(dirpath, exist_ok=True)


def copy_with_permissions(src: str, dst: str) -> None:
    """
    Copy file preserving permissions and metadata.

    Args:
        src: Source file path
        dst: Destination file path

    Raises:
        OSError: If copy operation fails
    """
    shutil.copy2(src, dst)


def get_file_size(filepath: str) -> int:
    """
    Get file size in bytes.

    Args:
        filepath: Path to file

    Returns:
        File size in bytes

    Raises:
        FileNotFoundError: If file doesn't exist
    """
    return os.path.getsize(filepath)


def is_file_modified_since(filepath: str, timestamp: float) -> bool:
    """
    Check if file was modified since given timestamp.

    Args:
        filepath: Path to file
        timestamp: Unix timestamp to compare against

    Returns:
        True if file was modified after timestamp

    Raises:
        FileNotFoundError: If file doesn't exist
    """
    return os.path.getmtime(filepath) > timestamp
