"""File locking mechanism for safe concurrent access."""

import os
from contextlib import contextmanager
from typing import Dict, Generator

from filelock import FileLock, Timeout


class LockTimeout(Exception):
    """Exception raised when file lock cannot be acquired."""
    pass


class FileLocker:
    """
    Manages file locks to prevent concurrent access to files.

    Uses filelock library for cross-platform file locking.
    """

    def __init__(self, timeout: int = 30):
        """
        Initialize file locker.

        Args:
            timeout: Maximum time to wait for lock acquisition (seconds)
        """
        self.timeout = timeout
        self.locks: Dict[str, FileLock] = {}

    @contextmanager
    def locked(self, filepath: str) -> Generator[FileLock, None, None]:
        """
        Context manager for locked file operations.

        Args:
            filepath: Path to file to lock

        Yields:
            FileLock object

        Raises:
            LockTimeout: If lock cannot be acquired within timeout

        Example:
            >>> locker = FileLocker()
            >>> with locker.locked("myfile.txt"):
            ...     # Perform file operations
            ...     pass
        """
        lock_path = f"{filepath}.lock"
        lock = FileLock(lock_path, timeout=self.timeout)

        try:
            lock.acquire()
            yield lock
        except Timeout as e:
            raise LockTimeout(
                f"Could not acquire lock for {filepath} within {self.timeout}s"
            ) from e
        finally:
            try:
                if lock.is_locked:
                    lock.release()
            except Exception:
                pass

            # Clean up lock file
            try:
                if os.path.exists(lock_path):
                    os.remove(lock_path)
            except Exception:
                pass

    def is_locked(self, filepath: str) -> bool:
        """
        Check if file is currently locked.

        Args:
            filepath: Path to file to check

        Returns:
            True if file is locked
        """
        lock_path = f"{filepath}.lock"
        return os.path.exists(lock_path)
