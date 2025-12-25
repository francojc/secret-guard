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

### Secret Detection

- Pattern-based secret detection (16 built-in patterns)
- Entropy-based detection for unknown secret types
- Support for multiple file formats (.env, YAML, JSON, etc.)
- Interactive review mode
- Allowlist management for false positives

### Encryption & Security

- AES-256-GCM authenticated encryption
- Multiple key storage backends:
  - System keyring (macOS Keychain, Linux Secret Service, Windows Credential Manager)
  - Encrypted file with PBKDF2 (100,000 iterations)
  - Environment variables (CI/CD)
- Emergency key recovery with separate password
- Key rotation with old key preservation
- Crash-safe operations with transaction logging

### File Safety

- Atomic file writes
- File locking for concurrent access
- Transaction logging for rollback
- Automatic backup creation

## Key Management

Secret-Guard provides flexible key management with multiple storage options:

```python
from secret_guard.storage.keyring import get_key_manager
from secret_guard.core.config import Config

# Auto-select best available backend
config = Config()
manager = get_key_manager(config)

# Save encryption key
from secret_guard.utils.crypto import generate_encryption_key
key = generate_encryption_key()
manager.save_key(key, "current")
```

For detailed information, see [Key Management Documentation](docs/KEY_MANAGEMENT.md).

## Development Status

This project is currently in **Phase 2 of development** (Key Management).

**Completed Phases**:

- ✅ Phase 1: Foundation & Safety
- ✅ Phase 2: Key Management

**Next Phase**:

- 🔄 Phase 3: Session Management

## License

MIT
