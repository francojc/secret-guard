# Secret-Guard

Protect secrets in your codebase for safe AI collaboration.

## Description

Secret-Guard is a tool designed to protect sensitive information in your codebase before sharing it with AI assistants or other collaborators. It scans your files for secrets, encrypts them, and replaces them with placeholders, allowing you to safely work with AI while keeping your credentials secure.

## Installation

```bash
pip install secret-guard
```

## Usage

```bash
# Scan for secrets
secret-guard scan .

# Protect secrets in files
secret-guard protect .

# Restore secrets
secret-guard restore .
```

## Features

- Pattern-based secret detection
- Entropy-based detection for unknown secret types
- AES-256-GCM encryption
- Crash-safe operations with transaction logging
- Support for multiple file formats (.env, YAML, JSON, etc.)
- Interactive review mode
- Allowlist management for false positives

## Development Status

This project is currently in Phase 1 of development (Foundation & Safety).

## License

MIT
