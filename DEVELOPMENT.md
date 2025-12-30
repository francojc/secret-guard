# Development Guide

Comprehensive guide for Secret-Guard development using uv package manager.

## Table of Contents

- [Initial Setup](#initial-setup)
- [Development Workflows](#development-workflows)
- [Testing](#testing)
- [Code Quality](#code-quality)
- [Building and Distribution](#building-and-distribution)
- [Troubleshooting](#troubleshooting)

## Initial Setup

### Installing uv

If you don't have uv installed:

```bash
# On macOS/Linux
curl -LsSf https://astral.sh/uv/install.sh | sh

# On Windows
powershell -c "irm https://astral.sh/uv/install.ps1 | iex"

# Or with pip
pip install uv
```

### Project Setup

```bash
# Clone repository
git clone https://github.com/francojc/secret-guard.git
cd secret-guard

# Install dependencies (creates .venv automatically)
uv sync

# Install with dev dependencies (default)
uv sync --all-extras

# Install without dev dependencies
uv sync --no-dev
```

**What `uv sync` does:**

1. Reads pyproject.toml and uv.lock
2. Creates a virtual environment in .venv/
3. Installs exact versions from lockfile
4. Installs the project in editable mode
5. Much faster than pip install -e ".[dev]"

## Development Workflows

### Common uv Commands

```bash
# Add a new dependency
uv add cryptography

# Add a dev dependency
uv add --dev pytest-mock

# Remove a dependency
uv remove package-name

# Update dependencies
uv lock --upgrade

# Update specific package
uv lock --upgrade-package cryptography

# Run a command in the venv
uv run python -c "import secret_guard; print(secret_guard.__version__)"

# Run CLI during development
uv run secret-guard protect .

# Run script
uv run python scripts/benchmark.py
```

### Working with Virtual Environments

```bash
# uv creates .venv automatically, but you can activate it:
source .venv/bin/activate  # macOS/Linux
.venv\Scripts\activate  # Windows

# Or run commands without activating:
uv run pytest
uv run secret-guard --help

# Check which Python is being used
uv run which python
```

### Dependency Management

**Adding Dependencies:**

```bash
# Add production dependency
uv add click>=8.1.0

# Add with specific version
uv add "cryptography>=41.0.0,<42"

# Add dev dependency
uv add --dev pytest-cov

# Add optional dependency group
uv add --optional security bandit safety
```

**Updating Dependencies:**

```bash
# Update all dependencies to latest compatible versions
uv lock --upgrade

# Update single package
uv lock --upgrade-package pytest

# Sync after updating lockfile
uv sync
```

## Testing

### Running Tests

```bash
# Run all tests
uv run pytest

# Run with coverage report
uv run pytest --cov=src --cov-report=html --cov-report=term

# Run specific test file
uv run pytest tests/unit/test_crypto.py

# Run specific test function
uv run pytest tests/unit/test_crypto.py::test_encryption_roundtrip

# Run tests matching pattern
uv run pytest -k "test_encrypt"

# Run tests in parallel
uv run pytest -n auto

# Run with verbose output
uv run pytest -v

# Stop on first failure
uv run pytest -x

# Show print statements
uv run pytest -s
```

### Test Categories

```bash
# Run only unit tests
uv run pytest tests/unit/

# Run only integration tests
uv run pytest tests/integration/

# Skip slow tests
uv run pytest -m "not slow"
```

## Code Quality

### Code Quality Checks

```bash
# Format code (auto-fix)
uv run black src/ tests/

# Check formatting without changes
uv run black --check src/ tests/

# Lint with ruff (auto-fix)
uv run ruff check --fix src/ tests/

# Lint without fixes
uv run ruff check src/ tests/

# Type checking
uv run mypy src/

# Security scanning
uv run bandit -r src/
uv run safety check

# Run all quality checks
uv run black src/ tests/ && \
  uv run ruff check src/ tests/ && \
  uv run mypy src/ && \
  uv run bandit -r src/
```

### Pre-commit Workflow

Before committing:

```bash
# 1. Format and lint
uv run black . && uv run ruff check --fix .

# 2. Run tests
uv run pytest

# 3. Type check
uv run mypy src/

# 4. Security check
uv run bandit -r src/
```

## Building and Distribution

### Local Testing of Package

```bash
# Build the package
uv build

# This creates:
# - dist/secret_guard-0.1.0.tar.gz
# - dist/secret_guard-0.1.0-py3-none-any.whl

# Install from local build
uv pip install dist/secret_guard-0.1.0-py3-none-any.whl

# Test CLI from installed package
secret-guard --version
```

### Publishing to PyPI

```bash
# Build package
uv build

# Upload to TestPyPI first
uv publish --publish-url https://test.pypi.org/legacy/

# Test installation from TestPyPI
uv pip install --index-url https://test.pypi.org/simple/ secret-guard

# Publish to PyPI
uv publish
```

## Working with Python Versions

```bash
# Use specific Python version
uv venv --python 3.9
uv venv --python 3.12

# Check current Python version
uv run python --version
```

## Troubleshooting

### Common Issues

**1. Dependencies out of sync:**

```bash
# Delete venv and reinstall
rm -rf .venv
uv sync
```

**2. Lock file conflicts:**

```bash
# Regenerate lock file
uv lock --upgrade
```

**3. Import errors:**

```bash
# Ensure package installed in editable mode
uv sync

# Check if package importable
uv run python -c "import secret_guard"
```

**4. Slow dependency resolution:**

```bash
# Use offline mode if dependencies already cached
uv sync --offline

# Clear cache if needed
uv cache clean
```

### Comparing with pip

| Task | uv | pip equivalent |
|------|-----|----------------|
| Install dependencies | `uv sync` | `pip install -e ".[dev]"` |
| Add dependency | `uv add click` | Edit pyproject.toml + `pip install click` |
| Run command | `uv run pytest` | `source .venv/bin/activate && pytest` |
| Update deps | `uv lock --upgrade` | `pip install --upgrade-strategy eager` |

## CI/CD Integration

When setting up GitHub Actions or other CI/CD:

```yaml
# .github/workflows/test.yml
- name: Install uv
  uses: astral-sh/setup-uv@v1

- name: Install dependencies
  run: uv sync

- name: Run tests
  run: uv run pytest
```

## Additional Resources

- [uv Documentation](https://github.com/astral-sh/uv)
- [pyproject.toml specification](https://packaging.python.org/en/latest/specifications/pyproject-toml/)
- [Secret-Guard Key Management Guide](docs/KEY_MANAGEMENT.md)

## Getting Help

- Check existing issues: [GitHub Issues](https://github.com/francojc/secret-guard/issues)
- Review test suite for examples: `tests/`
