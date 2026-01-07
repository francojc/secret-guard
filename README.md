# Secret-Guard

Protect secrets in your codebase for safe collaboration.

## Description

Secret-Guard is a tool designed to protect sensitive information in your codebase before sharing it with AI assistants or other collaborators. It scans your files for secrets, encrypts them, and replaces them with placeholders, allowing you to safely work with AI while keeping your credentials secure.

## Installation

### Using uv (Recommended)

The fastest way to install Secret-Guard is with [uv](https://github.com/astral-sh/uv):

```bash
# Install as a global CLI tool
uv tool install secret-guard

# Or add to a project
uv add secret-guard
```

### Using pip

```bash
pip install secret-guard
```

### Using pipx

```bash
pipx install secret-guard
```

## Quick Start

### Basic Workflow

```bash
# 1. Protect secrets before sharing code
secret-guard protect .

# Output:
# Created new session: a3f2d9c1
# Found 15 secrets in 3 files
# ✓ Protection complete!

# 2. Work on your code (secrets are now placeholders)
# Share with AI, commit to git, etc.

# 3. Restore secrets when done
secret-guard restore

# Output:
# Restoring secrets...
# ✓ Restored 15 secrets in 3 files
# Session marked as completed.
```

### Interactive Mode (Recommended)

```bash
# Review each detection before protecting
secret-guard protect . --interactive

# For each detection, you can:
# - Protect: Encrypt and replace with placeholder
# - Ignore: Skip this detection (false positive)
# - Allowlist: Add to allowlist (ignore in future scans)
# - Skip file: Skip remaining detections in file
# - Cancel: Abort the operation
```

## Usage

### Protect Secrets

```bash
# Protect all files in current directory
secret-guard protect .

# Interactive mode (review each detection)
secret-guard protect . --interactive

# Protect specific files
secret-guard protect .env config.yaml secrets.json

# Protect with additional exclusions
secret-guard protect . --exclude "*.log" --exclude "test/*"

# Use custom allowlist file
secret-guard protect . --allowlist-path /path/to/allowlist.json
```

### Restore Secrets

```bash
# Restore most recent session
secret-guard restore

# Restore specific session
secret-guard restore --session abc123

# Restore specific files
secret-guard restore .env config.yaml

# Force restore (skip validation)
secret-guard restore --force
```

### Manage Sessions

```bash
# List all sessions
secret-guard sessions list

# List only active sessions
secret-guard sessions list --status active

# Check session status
secret-guard sessions status abc123

# Clean up old sessions (older than 30 days)
secret-guard sessions clean

# Clean sessions older than 60 days
secret-guard sessions clean --older-than 60
```

### Manage Allowlist

```bash
# Add a specific value to allowlist (stored as hash)
secret-guard allowlist add "test_api_key_123" -d "Test API key"

# Add a regex pattern
secret-guard allowlist add-pattern "test_.*_key" -d "Test keys"

# List all allowlist entries
secret-guard allowlist list

# List only patterns
secret-guard allowlist list --type pattern

# Remove an entry
secret-guard allowlist remove "abc123..."

# Show statistics
secret-guard allowlist stats

# Clear all entries (with confirmation)
secret-guard allowlist clear
```

## Features

### Secret Detection

- Pattern-based secret detection (16 built-in patterns)
- Entropy-based detection for unknown secret types
- Support for multiple file formats (.env, YAML, JSON, etc.)
- Context-aware detection (extracts variable names)
- Detects: AWS keys, API keys, database URLs, private keys, tokens, and more

### Interactive Review & Allowlisting (NEW in Phase 4)

- **Interactive mode**: Review each detection before protecting
- **Rich terminal UI**: Syntax-highlighted code context with line numbers
- **Smart allowlisting**: SHA256 hash-based value storage (never stores plaintext)
- **Pattern support**: Regex patterns for flexible false positive filtering
- **Persistent**: Allowlist survives across sessions
- **Five actions**: Protect, ignore, allowlist, skip file, or cancel
- **Visual feedback**: Progress tracking and colored confidence levels

### Encryption & Security

- AES-256-GCM authenticated encryption
- Multiple key storage backends:
  - System keyring (macOS Keychain, Linux Secret Service, Windows Credential Manager)
  - Encrypted file with PBKDF2 (100,000 iterations)
  - Environment variables (CI/CD)
- Emergency key recovery with separate password
- Key rotation with old key preservation
- Crash-safe operations with transaction logging

### Session Management

- Protection sessions track all modified files
- Encrypted mapping storage (AES-256-GCM)
- Session validation before restore
- Automatic session cleanup
- XDG-compliant storage (`~/.local/state/secret-guard/`)

### File Safety

- Atomic file writes (never corrupts files)
- File locking prevents concurrent access issues
- Transaction logging enables crash recovery
- Automatic encrypted backups before any modification
- 30-day backup retention by default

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

This project is currently in **Phase 4 of development** (Interactive Review & Allowlisting).

**Completed Phases**:

- ✅ Phase 1: Foundation & Safety (100%)
- ✅ Phase 2: Key Management (100%)
- ✅ Phase 3: Protection & Encryption (100%)
- ✅ Phase 4: Interactive Review & Allowlisting (100%)

**What's Working Now**:

- Complete protect/restore workflow
- **Interactive review mode with rich terminal UI**
- **Allowlist management for false positive suppression**
- Session management with encrypted storage
- Automatic encrypted backups
- 16 built-in secret patterns + entropy detection
- Multiple key storage backends
- Transaction logging for crash safety
- Cross-platform support (macOS, Linux, Windows)

**Current Metrics**:

- **297+ tests passing** (72 new in Phase 4)
- **Test coverage**: 16% overall, 87-100% on new modules
- **~7,400 lines of code** across 38 Python files
- **5 CLI command groups**: protect, restore, sessions, allowlist, main

**Next Phases**:

- 🔄 Phase 5: CLI & Advanced Features
- 🔄 Phase 6: Testing & Documentation

## License

MIT
