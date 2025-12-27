"""Configuration management for Secret-Guard."""

import os
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional


@dataclass
class Config:
    """Configuration for Secret-Guard."""

    # File scanning patterns
    include: List[str] = field(default_factory=lambda: ["**/*"])
    exclude: List[str] = field(
        default_factory=lambda: [
            "**/node_modules/**",
            "**/.git/**",
            "**/dist/**",
            "**/build/**",
            "**/__pycache__/**",
            "**/.venv/**",
            "**/venv/**",
            "**/*.pyc",
            "**/.secret-guard/**",
        ]
    )

    # Pattern detection settings
    patterns: Dict[str, Any] = field(default_factory=dict)

    # Entropy settings
    entropy: Dict[str, Any] = field(
        default_factory=lambda: {
            "enabled": True,
            "threshold": 4.5,
            "min_length": 16,
        }
    )

    # Encryption settings
    encryption: Dict[str, Any] = field(default_factory=dict)

    # Key management settings
    key_management: Dict[str, Any] = field(
        default_factory=lambda: {
            "backend": "keyring",
            "fallback": "file",
        }
    )

    # Storage paths
    storage_path: str = ".secret-guard"
    key_path: str = ".secret-guard/keys"

    # File size threshold for streaming (bytes)
    streaming_threshold: int = 10 * 1024 * 1024  # 10 MB


def get_default_config() -> Config:
    """Return default configuration."""
    return Config()


def load_config(config_path: Optional[str] = None) -> Config:
    """
    Load configuration from file or return default.

    Args:
        config_path: Path to configuration file (defaults to .secret-guard.yml)

    Returns:
        Config object with settings

    Note:
        For Phase 3, we use default config. Full config file loading
        will be implemented in Phase 5.
    """
    # For Phase 3, always return default config
    # Full YAML config loading will be implemented in Phase 5
    return get_default_config()
