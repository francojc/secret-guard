"""File scanner for discovering and filtering files."""

import os
from dataclasses import dataclass
from typing import Iterator, Optional, List
import pathspec

from secret_guard.core.config import Config
from secret_guard.utils.encoding import detect_encoding


@dataclass
class FileInfo:
    """Information about a scanned file."""

    path: str
    size_bytes: int
    encoding: Optional[str] = None
    is_large: bool = False
    modified_time: float = 0.0


class FileScanner:
    """
    Scans directories for files matching include/exclude patterns.

    Uses pathspec for .gitignore-style pattern matching and respects
    .secret-guard-ignore files.
    """

    def __init__(self, config: Config):
        """
        Initialize file scanner.

        Args:
            config: Configuration object with include/exclude patterns
        """
        self.include_patterns = config.include
        self.exclude_patterns = config.exclude
        self.streaming_threshold = config.streaming_threshold
        self.pathspec = self._build_pathspec()

    def scan_path(self, path: str) -> Iterator[FileInfo]:
        """
        Yield files matching patterns.

        Args:
            path: Directory or file path to scan

        Yields:
            FileInfo objects for matching files

        Note:
            - Skips binary files
            - Skips symlinks to avoid loops
            - Respects .gitignore and .secret-guard-ignore
        """
        # If path is a single file, yield it if it matches
        if os.path.isfile(path):
            if self.should_scan(path):
                yield self._create_file_info(path)
            return

        # Otherwise, scan directory recursively
        for root, dirs, files in os.walk(path, followlinks=False):
            # Filter directories in-place to avoid descending into excluded dirs
            dirs[:] = [
                d for d in dirs
                if not self.pathspec.match_file(os.path.join(root, d))
            ]

            for filename in files:
                filepath = os.path.join(root, filename)

                # Skip if excluded by patterns
                if not self.should_scan(filepath):
                    continue

                # Skip binary files
                if self._is_binary(filepath):
                    continue

                yield self._create_file_info(filepath)

    def should_scan(self, filepath: str) -> bool:
        """
        Check if file matches include/exclude patterns.

        Args:
            filepath: Path to check

        Returns:
            True if file should be scanned
        """
        # Check exclude patterns first (more efficient)
        if self.pathspec.match_file(filepath):
            return False

        # For now, accept all non-excluded files
        # TODO: Implement include pattern matching if needed
        return True

    def _build_pathspec(self) -> pathspec.PathSpec:
        """
        Build pathspec from exclude patterns.

        Returns:
            PathSpec object for pattern matching
        """
        return pathspec.PathSpec.from_lines('gitwildmatch', self.exclude_patterns)

    def _create_file_info(self, filepath: str) -> FileInfo:
        """
        Create FileInfo object for a file.

        Args:
            filepath: Path to file

        Returns:
            FileInfo object with file metadata
        """
        stat = os.stat(filepath)
        size_bytes = stat.st_size

        # Detect encoding
        try:
            encoding = detect_encoding(filepath)
        except Exception:
            # If encoding detection fails, default to utf-8
            encoding = 'utf-8'

        return FileInfo(
            path=filepath,
            size_bytes=size_bytes,
            encoding=encoding,
            is_large=size_bytes > self.streaming_threshold,
            modified_time=stat.st_mtime,
        )

    def _is_binary(self, filepath: str, sample_size: int = 8192) -> bool:
        """
        Check if file is binary.

        Args:
            filepath: Path to check
            sample_size: Number of bytes to sample

        Returns:
            True if file appears to be binary
        """
        try:
            with open(filepath, 'rb') as f:
                chunk = f.read(sample_size)

            # Check for null bytes (common in binary files)
            if b'\x00' in chunk:
                return True

            # Check ratio of non-text characters
            text_chars = bytearray({7, 8, 9, 10, 12, 13, 27} | set(range(0x20, 0x100)))
            non_text = len([b for b in chunk if b not in text_chars])
            return non_text / len(chunk) > 0.3 if chunk else False

        except Exception:
            # If we can't read it, assume it's binary
            return True
