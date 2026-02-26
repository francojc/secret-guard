# Development Project Planning

**Project:** Secret-Guard
**Status:** Active Development (Phase 5 next)
**Last Updated:** 2026-02-26

## Project Overview

### Software Description

- **Application Type:** CLI tool
- **Target Platform:** Cross-platform (macOS, Linux, Windows)
- **Primary Language:** Python 3.9+
- **Key Libraries/Frameworks:** Click (CLI), cryptography (AES-256-GCM),
  keyring (key storage), questionary + rich (interactive UI), pathspec
  (gitignore-style matching), filelock (concurrent access safety)

### Problem Statement

- Developers need to share code with AI assistants but risk exposing
  secrets (API keys, tokens, database URLs, private keys) in the process.
- Target users are developers who collaborate with AI coding tools and
  want to protect credentials without manually redacting files.
- Existing solutions are either full-blown secret managers (overkill for
  this workflow) or simple regex scanners (no encryption, no restore).
  Secret-Guard fills the gap: scan, encrypt, share, restore.

### Goals and Non-Goals

#### Goals

- [x] Protect secrets with reversible encryption (protect/restore cycle)
- [x] Detect secrets via pattern matching and entropy analysis
- [x] Provide interactive review to suppress false positives
- [x] Support multiple key storage backends (keyring, file, env var)
- [ ] Complete CLI with config, status, and reporting commands (Phase 5)
- [ ] Achieve >80% test coverage on critical paths (Phase 6)
- [ ] Publish to PyPI as installable package (Phase 6)

#### Non-Goals

- Not a secret manager (no secret creation, rotation, or distribution)
- Not a git hook or pre-commit tool (though it could be used as one)
- Not a replacement for .gitignore or secret scanning CI tools
- No cloud/SaaS component — fully local, offline-capable

## Architecture and Design

### High-Level Architecture

- **Pattern:** CLI pipeline (scan → detect → encrypt → replace → restore)
- **Data Flow:** Files on disk → scanner → pattern matcher → encryption
  engine → placeholder replacement → session storage. Restore reverses
  the flow using session mappings.
- **Key Components:**
  - `core/` — Config, file scanner, encryption engine
  - `patterns/` — 16 built-in regex patterns + Shannon entropy detector
  - `parsers/` — Format-specific parsers (env, YAML, JSON, generic)
  - `commands/` — Click command groups (protect, restore, sessions, allowlist)
  - `interactive/` — Terminal UI for review and allowlist management
  - `storage/` — Session persistence, keyring backends, allowlist store
  - `utils/` — Crypto primitives, atomic file writes, file locking

### External Dependencies

- **APIs and Services:** None (fully offline)
- **Data Sources:** Local filesystem, system keyring
- **Build Tools:** uv (package manager), hatchling (build backend)

### Technical Constraints

- Python 3.9+ for broad compatibility
- AES-256-GCM for authenticated encryption (no weaker ciphers)
- Atomic file writes required — never corrupt user files
- XDG-compliant storage (`~/.local/state/secret-guard/`)
- Cross-platform keyring access (macOS Keychain, Linux Secret Service,
  Windows Credential Manager)

## Timeline and Milestones

### Phase 1: Foundation & Safety — COMPLETE

- [x] File scanner with pathspec-based pattern matching
- [x] 16 built-in secret detection patterns
- [x] Shannon entropy calculator for unknown secret types
- [x] File parsers (env, YAML, JSON, generic)
- [x] File safety infrastructure (atomic writes, locking, transactions)

### Phase 2: Key Management — COMPLETE

- [x] Multiple key storage backends (keyring, encrypted file, env var)
- [x] PBKDF2 key derivation (100,000 iterations)
- [x] Emergency key recovery
- [x] Key rotation with old key preservation

### Phase 3: Protection & Encryption — COMPLETE

- [x] AES-256-GCM encryption engine
- [x] Session management with encrypted storage
- [x] Protect and restore CLI commands
- [x] Automatic encrypted backups
- [x] Crash recovery via transaction logging

### Phase 4: Interactive Review & Allowlisting — COMPLETE

- [x] Interactive review mode with rich terminal UI
- [x] Allowlist management (hash-based values + regex patterns)
- [x] Five review actions (protect, ignore, allowlist, skip file, cancel)
- [x] Progress tracking and colored confidence levels

### Phase 5: CLI & Advanced Features — NEXT

- [ ] Configuration command (`secret-guard config`)
- [ ] Status/info command for session inspection
- [ ] Output reporters (text, JSON, SARIF)
- [ ] Streaming/large file support
- [ ] Custom pattern loading from config files

### Phase 6: Testing & Documentation

- [ ] Increase test coverage to >80% on critical paths
- [ ] Performance benchmarks
- [ ] End-to-end test suite
- [ ] API documentation generation
- [ ] PyPI packaging and release

## Resources and Requirements

### Development Environment

- Python 3.9+ via system or pyenv
- uv for dependency management and virtual environments
- pytest + hypothesis for testing
- black, ruff, mypy, bandit for code quality

### Infrastructure

- GitHub repository: `francojc/secret-guard`
- CI/CD: GitHub Actions (planned)
- Package registry: PyPI (planned)

### Collaboration

- Solo development with AI-assisted coding
- Conventional commits, feature branches, rebase workflow

## Risk Assessment

### Technical Risks

- Keyring access varies across platforms and environments. Mitigation:
  multiple backend fallbacks (keyring → encrypted file → env var).
- Entropy-based detection produces false positives. Mitigation:
  interactive review mode and persistent allowlist.
- Large files could cause performance issues. Mitigation: planned
  streaming support in Phase 5.

### Scope Risks

- Feature creep into secret management territory. Guardrail: strict
  non-goals list above.
- Phase 5 scope is broad (config, reporters, streaming). May need
  to split into sub-phases or prioritize.

## Success Metrics

### Functional Criteria

- [x] Core protect/restore cycle works end-to-end
- [x] Interactive review suppresses false positives
- [ ] All planned CLI commands implemented
- [ ] Package installable via `uv tool install` / `pip install`

### Quality Criteria

- [x] 297+ tests passing
- [ ] >80% coverage on core/, commands/, patterns/
- [ ] No critical or high-severity bandit findings
- [ ] Complete user-facing documentation

### Adoption Criteria

- [ ] Published on PyPI
- [ ] README includes quick-start that works out of the box
- [ ] Feedback mechanism via GitHub Issues
