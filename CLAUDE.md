# Secret-Guard

Protect secrets in your codebase for safe AI collaboration. CLI tool
built with Python 3.9+ and Click. Scans files for secrets, encrypts
them with AES-256-GCM, replaces with placeholders, and restores on
demand.

## Build, test, and run

```bash
# Install dependencies (creates .venv automatically)
uv sync

# Run all tests
uv run pytest

# Run specific test file
uv run pytest tests/unit/test_crypto.py

# Run tests in parallel
uv run pytest -n auto

# Format code
uv run black src/ tests/

# Lint (auto-fix)
uv run ruff check --fix src/ tests/

# Type checking
uv run mypy src/

# Security scan
uv run bandit -r src/

# Run CLI during development
uv run secret-guard --help
uv run secret-guard protect .
uv run secret-guard protect . --interactive
```

## Directory structure

```
src/secret_guard/
├── cli.py              # Click CLI entry point
├── commands/           # CLI command groups (protect, restore, sessions, allowlist)
├── core/               # Config, scanner, encryption engine
├── interactive/        # Interactive review UI (questionary + rich)
├── parsers/            # File format parsers (.env, YAML, JSON, generic)
├── patterns/           # Secret detection patterns (16 built-in + entropy)
├── reporters/          # Output reporters (placeholder — not yet implemented)
├── storage/            # Session storage, keyring backends, allowlist
└── utils/              # Crypto utilities, file safety (atomic writes, locking)
tests/
├── unit/               # Unit tests
└── integration/        # Integration tests
docs/                   # KEY_MANAGEMENT.md
specs/                  # Project planning and progress tracking
logs/                   # Weekly reviews and session logs
```

## Code standards

- **Formatter:** black (line-length 88)
- **Linter:** ruff (line-length 88, target py39)
- **Type checker:** mypy (strict mode)
- **Security:** bandit
- **Python:** 3.9+ minimum, type hints throughout
- **Naming:** snake_case for functions/variables, PascalCase for classes
- **Commits:** conventional commits (`type(scope): message`)

## Known gotchas

- **Keyring backend in tests:** System keyring may not be available in
  CI or headless environments. Tests that touch keyring should mock or
  use the encrypted file backend.
- **Coverage:** 16% overall but 87-100% on newer modules. Coverage
  report includes all source, so the headline number is misleading.
- **reporters module:** Placeholder — not yet implemented (Phase 5).
- **File locking:** Uses `filelock` library. Tests that create lock
  files in temp directories can leave stale locks if interrupted.

## Development status

Phase 4 complete (Interactive Review & Allowlisting). Phases 5-6
remaining. See `specs/progress.md` for detailed tracking.

## Key files

- `pyproject.toml` — dependencies, tool config, entry points
- `implementation_plan.md` — original 6-phase implementation plan
- `conceptual_plan.md` — design rationale and architecture decisions
- `DEVELOPMENT.md` — comprehensive dev guide with uv workflows
- `CONTRIBUTING.md` — contributor setup and workflow
- `specs/` — project planning, progress, and implementation specs
- `logs/` — weekly reviews and session logs
