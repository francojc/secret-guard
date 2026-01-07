# Changelog

All notable changes to Secret-Guard will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Phase 4: Interactive Review & Allowlisting (2026-01-07)

#### Added

- **Interactive Review Mode**: Review each secret detection before protecting
  - Rich terminal UI with syntax-highlighted code context
  - Shows 3 lines of context before/after each detection
  - Five action choices: protect, ignore, allowlist, skip file, or cancel
  - Progress tracking (Detection X of Y)
  - Confidence level color-coding (high=red, medium=yellow, low=dim)
  - Supports 30+ file types with appropriate syntax highlighting

- **Allowlist Management System**: SHA256 hash-based false positive suppression
  - Stores values as hashes (never plaintext) for security
  - Regex pattern support for flexible matching
  - JSON persistence with atomic writes
  - XDG-compliant storage (`~/.local/state/secret-guard/allowlist.json`)
  - Statistics tracking (total entries, hash vs pattern counts, last updated)

- **New CLI Commands** (`secret-guard allowlist`):
  - `add <value>` - Add a value to allowlist (stored as SHA256 hash)
  - `add-pattern <pattern>` - Add regex pattern to allowlist
  - `list` - List all allowlist entries with rich table display
  - `remove <identifier>` - Remove entry by hash or pattern
  - `clear` - Clear all entries (with confirmation prompt)
  - `stats` - Show allowlist statistics

- **Detector Enhancements**:
  - Optional `allowlist` parameter for automatic filtering
  - Optional `interactive` parameter for review mode
  - Auto-adds user-allowlisted values during interactive review
  - Backward compatible (allowlist/interactive are optional)

- **Protect Command Enhancements**:
  - `--interactive` / `-i` flag for interactive review mode
  - `--allowlist-path` option for custom allowlist file location
  - Updated help text with interactive examples

#### Technical Details

- **New Modules**:
  - `src/secret_guard/core/allowlist.py` (102 lines, 100% test coverage)
  - `src/secret_guard/interactive/review.py` (108 lines, 87% test coverage)
  - `src/secret_guard/commands/allowlist.py` (110 lines)

- **Modified Modules**:
  - `src/secret_guard/core/detector.py` (+40 lines for allowlist integration)
  - `src/secret_guard/commands/protect.py` (+20 lines for interactive flag)
  - `src/secret_guard/cli.py` (registered allowlist command group)

- **Dependencies**:
  - Added: `questionary` for interactive prompts
  - Added: `rich` for terminal UI and syntax highlighting

- **Testing**:
  - 72 new tests (all passing)
  - 34 allowlist unit tests (100% coverage)
  - 27 interactive review unit tests (87% coverage)
  - 11 integration tests (full workflow validation)
  - Total test suite: 297+ tests passing

### Phase 3: Protection & Encryption (Completed)

#### Added
- Complete protect/restore workflow with encrypted secret mapping
- Session management with encrypted storage (XDG-compliant paths)
- Encrypted backup system with 30-day retention
- CLI commands: `protect`, `restore`, `sessions` (list/status/clean/repair)
- Placeholder format: `SECRET_GUARD_{id}_{hint}`
- Transaction logging for crash-safe operations

### Phase 2: Key Management (Completed)

#### Added
- AES-256-GCM authenticated encryption
- PBKDF2 key derivation (100,000 iterations)
- Three key storage backends:
  - KeyringBackend (system keychain integration)
  - FileBackend (password-protected encrypted files)
  - EnvBackend (read-only for CI/CD environments)
- Emergency key recovery with separate password
- Key rotation with old key preservation

### Phase 1: Foundation & Safety (Completed)

#### Added
- FileScanner with .gitignore pattern respect
- 16 built-in secret patterns + entropy-based detection
- Format-specific parsers (.env, YAML, JSON, generic)
- Cross-platform file locking and atomic writes
- Transaction logging for crash-safe operations
- Binary file detection and encoding support

## Version History

- **v0.1.0** (In Development) - Phases 1-4 complete (70% overall)
  - Foundation, key management, protection, and interactive review functional
  - Remaining: Advanced CLI features (Phase 5), comprehensive docs (Phase 6)

[Unreleased]: https://github.com/francojc/secret-guard/compare/v0.0.1...HEAD
