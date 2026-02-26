# Development Implementation Details

**Project:** Secret-Guard
**Status:** Active Development
**Last Updated:** 2026-02-26

## Architecture

### System Design

- **Architecture Pattern:** CLI pipeline (scan → detect → encrypt → replace → restore)
- **Primary Language:** Python 3.9+
- **Framework:** Click (CLI), cryptography (encryption)
- **Build System:** hatchling (via pyproject.toml)

### Component Overview

```
src/secret_guard/
├── cli.py              # Click CLI entry point and command group registration
├── commands/           # CLI command implementations
│   ├── protect.py      # Protect command (scan, encrypt, replace)
│   ├── restore.py      # Restore command (decrypt, replace back)
│   ├── sessions.py     # Session management commands (list, status, clean)
│   └── allowlist.py    # Allowlist management commands (add, remove, list, etc.)
├── core/               # Business logic
│   └── config.py       # Configuration and defaults
├── interactive/        # Terminal UI
│   └── ...             # Questionary-based review prompts, rich formatting
├── parsers/            # File format handlers
│   └── ...             # EnvParser, YamlParser, JsonParser, GenericParser
├── patterns/           # Secret detection
│   └── ...             # PatternRegistry (16 built-in), entropy calculator
├── reporters/          # Output formatting (placeholder — Phase 5)
├── storage/            # Persistence layer
│   └── ...             # Session store, keyring backends, allowlist store
└── utils/              # Shared utilities
    └── ...             # Crypto primitives, atomic writes, file locking
tests/
├── unit/               # Unit tests per module
├── integration/        # End-to-end workflow tests
└── __init__.py
docs/
└── KEY_MANAGEMENT.md   # Key management documentation
specs/                  # Project planning and tracking
logs/                   # Weekly reviews and session logs
```

### Key Modules

1. **core/**
   - **Purpose:** Configuration, file scanning, encryption engine
   - **Public Interface:** `Config`, `FileScanner`, `FileInfo`
   - **Dependencies:** pathspec, chardet

2. **patterns/**
   - **Purpose:** Secret detection via regex patterns and entropy analysis
   - **Public Interface:** `PatternRegistry`, `detect_secrets()`,
     `calculate_entropy()`
   - **Dependencies:** None (stdlib re, math)

3. **parsers/**
   - **Purpose:** Extract key-value pairs from different file formats
   - **Public Interface:** `EnvParser`, `YamlParser`, `JsonParser`,
     `GenericParser` (all extend base `Parser`)
   - **Dependencies:** pyyaml, python-dotenv

4. **commands/**
   - **Purpose:** Click command implementations for CLI interface
   - **Public Interface:** `protect`, `restore`, `sessions`, `allowlist`
     command groups
   - **Dependencies:** click, core/, patterns/, parsers/, storage/

5. **interactive/**
   - **Purpose:** Terminal UI for reviewing detections and managing
     allowlist interactively
   - **Public Interface:** Review prompt flow, allowlist prompts
   - **Dependencies:** questionary, rich

6. **storage/**
   - **Purpose:** Session persistence, key storage backends, allowlist
   - **Public Interface:** `SessionStore`, `KeyManager` (keyring,
     file, env backends), `AllowlistStore`
   - **Dependencies:** keyring, cryptography, filelock

7. **utils/**
   - **Purpose:** Crypto primitives and file safety
   - **Public Interface:** `generate_encryption_key()`, `encrypt()`,
     `decrypt()`, `atomic_write()`, `FileLocker`, `TransactionLog`
   - **Dependencies:** cryptography, filelock

### Data Model

- **Primary Data Structures:** `FileInfo` (scan results), `Detection`
  (secret match with context), `Session` (protection session with
  encrypted mappings), `AllowlistEntry` (hash or pattern)
- **Persistence Layer:** Local filesystem
  (`~/.local/state/secret-guard/`)
- **Serialization Format:** JSON (sessions, allowlist, transaction logs)
- **Migration Strategy:** Not yet needed (pre-1.0)

## Development Environment

### Setup

- **Language Runtime:** Python 3.9+ (system or pyenv)
- **Package Manager:** uv with uv.lock
- **Environment Management:** uv-managed .venv
- **Local Services:** None required (fully local tool)

### Build and Run

```bash
# Install dependencies
uv sync

# Run CLI
uv run secret-guard --help
uv run secret-guard protect . --interactive

# Build package
uv build
```

### Code Standards

- **Formatting:** black (line-length 88, target py39)
- **Linting:** ruff (line-length 88, target py39)
- **Type Checking:** mypy (strict mode, python_version 3.9)
- **Naming Conventions:** snake_case for functions/variables,
  PascalCase for classes, UPPER_CASE for constants

## Testing Strategy

### Test Levels

- **Unit Tests:** pytest, `tests/unit/`, one test file per module
- **Integration Tests:** pytest, `tests/integration/`, end-to-end
  workflows
- **Property Tests:** hypothesis for crypto and pattern detection

### Running Tests

```bash
# All tests
uv run pytest

# Unit tests only
uv run pytest tests/unit/

# Integration tests only
uv run pytest tests/integration/

# With coverage
uv run pytest --cov=src --cov-report=html --cov-report=term

# Parallel execution
uv run pytest -n auto

# Stop on first failure
uv run pytest -x
```

### Coverage Targets

- **Overall:** >80% (currently 16% — Phase 6 goal)
- **Critical Paths:** >90% for core/, patterns/, utils/crypto
- **Exclusions:** reporters/ (placeholder), interactive/ (hard to
  unit test terminal UI)

### Test Data

- **Fixtures:** Inline in test files and `tests/` subdirectories
- **Mocks/Stubs:** keyring backend mocked in tests; temp directories
  for file operations
- **Test Databases:** N/A (filesystem-based storage)

## Deployment

### Target Environment

- **Platform:** PyPI (package registry)
- **Runtime:** Python 3.9+ interpreter
- **Configuration:** XDG-compliant paths, environment variables for
  CI/CD key backend

### CI/CD Pipeline

- **Platform:** GitHub Actions (planned)
- **Triggers:** On push, on PR
- **Stages:** Lint (black, ruff) → Type check (mypy) → Security
  (bandit) → Test (pytest) → Build (hatchling)
- **Artifact Publishing:** PyPI via `uv publish`

### Release Process

- **Versioning:** SemVer (currently 0.1.0-dev)
- **Changelog:** CHANGELOG.md maintained manually
- **Release Steps:** Tag → build → publish to PyPI → GitHub Release
- **Rollback Procedure:** Yank from PyPI + publish patch

## Monitoring and Observability

### Logging

- **Framework:** Python stdlib logging (not yet widely used)
- **Log Levels:** DEBUG for crypto operations, INFO for user actions,
  WARNING for fallback behavior, ERROR for failures
- **Structured Logging:** Not implemented (CLI tool — stdout/stderr)

### Error Handling

- **Error Types:** Click exceptions for CLI errors, custom exceptions
  for crypto/storage failures
- **User-Facing Errors:** Click-formatted error messages with
  suggestions
- **Error Reporting:** N/A (local CLI tool)

### Health Checks

- **Endpoints or Signals:** `secret-guard --version` for basic check
- **Dependency Checks:** Key backend availability tested at runtime

## Security Considerations

### Input Validation

- **User Input:** File paths validated, glob patterns sanitized via
  pathspec
- **API Boundaries:** N/A (no network API)
- **File Handling:** Atomic writes, file locking, binary detection,
  encoding validation

### Authentication and Authorization

- **Auth Method:** None (local tool, no network)
- **Permission Model:** Filesystem permissions
- **Secret Management:** Encryption keys stored in system keyring or
  PBKDF2-encrypted file; never stored in plaintext

### Dependency Security

- **Audit Process:** `uv run bandit -r src/` and `uv run safety check`
- **Update Strategy:** `uv lock --upgrade` periodically
- **Known Vulnerabilities:** None currently flagged

## Decision Log

| Date | Decision | Rationale | Alternatives Considered |
|------|----------|-----------|------------------------|
| 2024-12 | AES-256-GCM for encryption | Authenticated encryption prevents tampering; industry standard | ChaCha20-Poly1305 (less library support in Python) |
| 2024-12 | Click for CLI framework | Mature, well-documented, good subcommand support | argparse (too basic), typer (Click wrapper, less control) |
| 2024-12 | XDG paths for storage | Cross-platform convention, avoids dotfile clutter in $HOME | ~/.secret-guard/ (non-standard) |
| 2024-12 | Keyring fallback chain | Not all environments have system keyring | Single backend (would fail in CI) |
| 2025-12 | SHA256 hashes for allowlist | Never stores plaintext secrets in config | Plaintext storage (security risk), encrypted storage (key dependency) |
| 2025-12 | questionary + rich for interactive UI | Rich terminal formatting, good prompt library | Click prompts (too basic), textual (overkill for prompts) |
